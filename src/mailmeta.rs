#![allow(dead_code, unused_imports)]

//! Mail metadata — SPF, DKIM, DMARC, DNSBL parsing complet

use crate::errors::ValidationError;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::lookup::Lookup;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct MailHealth {
    pub domain: String,
    pub spf: SpfRecord,
    pub dkim: DkimStatus,
    pub dmarc: DmarcRecord,
    pub dnsbl: DnsblStatus,
    pub score: u8,
}

#[derive(Debug, Clone)]
pub struct SpfRecord {
    pub present: bool,
    pub record: String,
    pub mechanisms: Vec<String>,
    pub all_policy: AllPolicy,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AllPolicy {
    Pass,       // +all
    Neutral,    // ?all
    SoftFail,   // ~all
    HardFail,   // -all
    None,
}

#[derive(Debug, Clone)]
pub struct DkimStatus {
    pub selectors_found: Vec<String>,
    pub has_dkim: bool,
}

#[derive(Debug, Clone)]
pub struct DmarcRecord {
    pub present: bool,
    pub record: String,
    pub policy: String,
    pub pct: u8,
    pub rua: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DnsblStatus {
    pub listed: Vec<String>,
    pub clean: bool,
}

impl MailHealth {
    pub async fn analyze(domain: &str, sending_ip: Option<IpAddr>) -> Result<Self, ValidationError> {
        let resolver = create_resolver()?;
        
        let spf = check_spf(&resolver, domain).await?;
        let dkim = check_dkim(&resolver, domain).await?;
        let dmarc = check_dmarc(&resolver, domain).await?;
        let dnsbl = if let Some(ip) = sending_ip {
            check_dnsbl(&resolver, ip).await?
        } else {
            DnsblStatus { listed: vec![], clean: true }
        };
        
        let score = calculate_mail_health_score(&spf, &dkim, &dmarc, &dnsbl);
        
        Ok(Self {
            domain: domain.to_string(),
            spf,
            dkim,
            dmarc,
            dnsbl,
            score,
        })
    }
}

fn create_resolver() -> Result<TokioAsyncResolver, ValidationError> {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(5);
    opts.attempts = 2;
    
    Ok(TokioAsyncResolver::tokio(ResolverConfig::default(), opts))
}

async fn check_spf(resolver: &TokioAsyncResolver, domain: &str) -> Result<SpfRecord, ValidationError> {
    match resolver.txt_lookup(domain).await {
        Ok(lookup) => {
            for record in lookup.iter() {
                let txt = record.to_string();
                if txt.starts_with("v=spf1") {
                    let mechanisms = parse_spf_mechanisms(&txt);
                    let all_policy = detect_all_policy(&txt);
                    
                    return Ok(SpfRecord {
                        present: true,
                        record: txt,
                        mechanisms,
                        all_policy,
                    });
                }
            }
            
            Ok(SpfRecord {
                present: false,
                record: String::new(),
                mechanisms: vec![],
                all_policy: AllPolicy::None,
            })
        }
        Err(_) => Ok(SpfRecord {
            present: false,
            record: String::new(),
            mechanisms: vec![],
            all_policy: AllPolicy::None,
        }),
    }
}

fn parse_spf_mechanisms(record: &str) -> Vec<String> {
    record
        .split_whitespace()
        .skip(1)
        .filter(|part| !part.starts_with("v="))
        .map(|s| s.to_string())
        .collect()
}

fn detect_all_policy(record: &str) -> AllPolicy {
    if record.contains(" +all") {
        AllPolicy::Pass
    } else if record.contains(" ?all") {
        AllPolicy::Neutral
    } else if record.contains(" ~all") {
        AllPolicy::SoftFail
    } else if record.contains(" -all") {
        AllPolicy::HardFail
    } else {
        AllPolicy::None
    }
}

async fn check_dkim(resolver: &TokioAsyncResolver, domain: &str) -> Result<DkimStatus, ValidationError> {
    let common_selectors = vec![
        "default", "selector1", "selector2", "k1", "k2", "dkim", 
        "mail", "mx", "google", "amazonses", "sendgrid", "mailgun",
        "mandrill", "sparkpost", "postmark", "ses",
    ];
    
    let mut found = Vec::new();
    
    for selector in common_selectors {
        let dkim_domain = format!("{}._domainkey.{}", selector, domain);
        
        if let Ok(lookup) = resolver.txt_lookup(&dkim_domain).await {
            for record in lookup.iter() {
                let txt = record.to_string();
                if txt.contains("v=DKIM1") || txt.contains("k=rsa") || txt.contains("p=") {
                    found.push(selector.to_string());
                    break;
                }
            }
        }
    }
    
    Ok(DkimStatus {
        has_dkim: !found.is_empty(),
        selectors_found: found,
    })
}

async fn check_dmarc(resolver: &TokioAsyncResolver, domain: &str) -> Result<DmarcRecord, ValidationError> {
    let dmarc_domain = format!("_dmarc.{}", domain);
    
    match resolver.txt_lookup(&dmarc_domain).await {
        Ok(lookup) => {
            for record in lookup.iter() {
                let txt = record.to_string();
                if txt.starts_with("v=DMARC1") {
                    let policy = extract_dmarc_tag(&txt, "p");
                    let pct = extract_dmarc_tag(&txt, "pct")
                        .parse::<u8>()
                        .unwrap_or(100);
                    let rua = extract_dmarc_rua(&txt);
                    
                    return Ok(DmarcRecord {
                        present: true,
                        record: txt,
                        policy,
                        pct,
                        rua,
                    });
                }
            }
            
            Ok(DmarcRecord {
                present: false,
                record: String::new(),
                policy: String::new(),
                pct: 0,
                rua: vec![],
            })
        }
        Err(_) => Ok(DmarcRecord {
            present: false,
            record: String::new(),
            policy: String::new(),
            pct: 0,
            rua: vec![],
        }),
    }
}

fn extract_dmarc_tag(record: &str, tag: &str) -> String {
    let prefix = format!("{}=", tag);
    for part in record.split(';') {
        let trimmed = part.trim();
        if trimmed.starts_with(&prefix) {
            return trimmed[prefix.len()..].trim().to_string();
        }
    }
    String::new()
}

fn extract_dmarc_rua(record: &str) -> Vec<String> {
    let rua_str = extract_dmarc_tag(record, "rua");
    if rua_str.is_empty() {
        return vec![];
    }
    
    rua_str
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

async fn check_dnsbl(resolver: &TokioAsyncResolver, ip: IpAddr) -> Result<DnsblStatus, ValidationError> {
    let dnsbls = vec![
        "zen.spamhaus.org",
        "bl.spamcop.net",
        "b.barracudacentral.org",
        "dnsbl.sorbs.net",
    ];
    
    let reversed_ip = match ip {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            format!("{}.{}.{}.{}", octets[3], octets[2], octets[1], octets[0])
        }
        IpAddr::V6(_) => return Ok(DnsblStatus { listed: vec![], clean: true }),
    };
    
    let mut listed = Vec::new();
    
    for dnsbl in dnsbls {
        let query = format!("{}.{}", reversed_ip, dnsbl);
        
        if resolver.ipv4_lookup(&query).await.is_ok() {
            listed.push(dnsbl.to_string());
        }
    }
    
    Ok(DnsblStatus {
        clean: listed.is_empty(),
        listed,
    })
}

fn calculate_mail_health_score(
    spf: &SpfRecord,
    dkim: &DkimStatus,
    dmarc: &DmarcRecord,
    dnsbl: &DnsblStatus,
) -> u8 {
    let mut score = 0u8;
    
    // SPF (30 points max)
    if spf.present {
        score += 15;
        match spf.all_policy {
            AllPolicy::HardFail => score += 15,
            AllPolicy::SoftFail => score += 10,
            AllPolicy::Neutral => score += 5,
            _ => {}
        }
    }
    
    // DKIM (30 points max)
    if dkim.has_dkim {
        score += 20;
        if dkim.selectors_found.len() >= 2 {
            score += 10;
        }
    }
    
    // DMARC (30 points max)
    if dmarc.present {
        score += 15;
        match dmarc.policy.as_str() {
            "reject" => score += 15,
            "quarantine" => score += 10,
            "none" => score += 5,
            _ => {}
        }
    }
    
    // DNSBL (10 points si propre, malus proportionnel si listé). Avant ce correctif,
    // un DNSBL propre n'ajoutait rien : le score "parfait" (SPF hardfail + DKIM 2+
    // sélecteurs + DMARC reject) plafonnait à 90/100 au lieu de 100, incohérent avec
    // les commentaires "30 points max" × 3 ci-dessus qui ne laissaient que 10 points
    // non attribués pour DNSBL.
    if dnsbl.clean {
        score = score.saturating_add(10);
    } else {
        score = score.saturating_sub(10 * dnsbl.listed.len() as u8);
    }
    
    score.min(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_spf_all_policy() {
        assert_eq!(detect_all_policy("v=spf1 mx -all"), AllPolicy::HardFail);
        assert_eq!(detect_all_policy("v=spf1 mx ~all"), AllPolicy::SoftFail);
        assert_eq!(detect_all_policy("v=spf1 mx ?all"), AllPolicy::Neutral);
        assert_eq!(detect_all_policy("v=spf1 mx +all"), AllPolicy::Pass);
        assert_eq!(detect_all_policy("v=spf1 mx"), AllPolicy::None);
    }
    
    #[test]
    fn test_extract_dmarc_tag() {
        let record = "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com";
        assert_eq!(extract_dmarc_tag(record, "p"), "reject");
        assert_eq!(extract_dmarc_tag(record, "pct"), "100");
    }
    
    #[test]
    fn test_mail_health_score() {
        let spf = SpfRecord {
            present: true,
            record: "v=spf1 -all".into(),
            mechanisms: vec!["-all".into()],
            all_policy: AllPolicy::HardFail,
        };
        
        let dkim = DkimStatus {
            has_dkim: true,
            selectors_found: vec!["default".into(), "k1".into()],
        };
        
        let dmarc = DmarcRecord {
            present: true,
            record: "v=DMARC1; p=reject".into(),
            policy: "reject".into(),
            pct: 100,
            rua: vec![],
        };
        
        let dnsbl = DnsblStatus {
            clean: true,
            listed: vec![],
        };
        
        let score = calculate_mail_health_score(&spf, &dkim, &dmarc, &dnsbl);
        assert_eq!(score, 100);
    }
}
