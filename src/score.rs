#![allow(dead_code)]

//! Scoring de secrets — pondération finale avant report + mail health integration

use crate::config::SECRET_SCORE_THRESHOLD_VALIDATE;
use crate::mailmeta::MailHealth;
use crate::quota::AggregatedQuota;
use crate::types::{Score, Secret, Severity};

pub fn calculate_final_score(secret: &Secret, validated: bool) -> Score {
    let mut score = secret.score.get();
    
    if validated {
        score = 100;
    } else if score >= SECRET_SCORE_THRESHOLD_VALIDATE {
        score = score.saturating_sub(10);
    }
    
    Score::new(score)
}

pub fn determine_severity(secret: &Secret, validated: bool, has_permissions: bool) -> Severity {
    if validated {
        if has_permissions || secret.family == "AWS" {
            Severity::Crit
        } else {
            Severity::High
        }
    } else if secret.score.get() >= 80 {
        Severity::High
    } else if secret.score.get() >= 60 {
        Severity::Med
    } else {
        Severity::Low
    }
}

pub fn calculate_mail_spamability_score(
    secret: &Secret,
    validated: bool,
    mail_health: Option<&MailHealth>,
    quota: Option<&AggregatedQuota>,
) -> u8 {
    let mut spam_score = 0u8;
    
    // Base: credential validé = 30 points
    if validated {
        spam_score = spam_score.saturating_add(30);
    } else if secret.score.get() >= SECRET_SCORE_THRESHOLD_VALIDATE {
        spam_score = spam_score.saturating_add(15);
    }
    
    // Mail health (SPF/DKIM/DMARC/DNSBL) = 40 points max. Arithmétique en u32 : avec
    // `health.score` et `40` tous les deux des `u8`, `health.score * 40` dépasse 255
    // dès que `health.score > 6` et panique en debug (overflow). La division ramène
    // toujours le résultat dans l'intervalle [0,100], sûr à reconvertir en `u8`.
    if let Some(health) = mail_health {
        let contribution = u32::from(health.score) * 40 / 100;
        spam_score = spam_score.saturating_add(contribution as u8);
    }
    
    // Quota/capacity = 30 points max. Même précaution de débordement qu'au-dessus.
    if let Some(q) = quota {
        let capacity_score = q.calculate_capacity_score();
        let contribution = u32::from(capacity_score) * 30 / 100;
        spam_score = spam_score.saturating_add(contribution as u8);
    }
    
    spam_score.min(100)
}

pub fn describe_mail_capability(
    secret: &Secret,
    validated: bool,
    mail_health: Option<&MailHealth>,
    quota: Option<&AggregatedQuota>,
) -> String {
    let spam_score = calculate_mail_spamability_score(secret, validated, mail_health, quota);
    
    let mut desc = vec![format!("Spam-ability: {}/100", spam_score)];
    
    if let Some(health) = mail_health {
        desc.push(format!(
            "Mail health: SPF={} DKIM={} DMARC={} DNSBL={}",
            if health.spf.present { "✓" } else { "✗" },
            if health.dkim.has_dkim { "✓" } else { "✗" },
            if health.dmarc.present { "✓" } else { "✗" },
            if health.dnsbl.clean { "✓" } else { "✗" },
        ));
    }
    
    if let Some(q) = quota {
        if let Some(remaining) = q.daily_remaining {
            desc.push(format!("Daily remaining: {}", remaining));
        }
        if let Some(rate) = q.rate_limit_per_second {
            desc.push(format!("Rate limit: {}/s", rate));
        }
        if let Some(balance) = q.balance {
            desc.push(format!("Balance: ${:.2}", balance));
        }
    }
    
    desc.join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SecretId;
    use crate::mailmeta::{SpfRecord, DkimStatus, DmarcRecord, DnsblStatus, AllPolicy};

    fn dummy_secret(score: u8) -> Secret {
        Secret {
            id: SecretId(1),
            family: "Test".into(),
            field: "test".into(),
            value: "test_value".into(),
            url: "http://example.com".into(),
            file_path: None,
            line: 1,
            context: "test context".into(),
            score: Score::new(score),
            entropy: 4.0,
            mail_from: None,
        }
    }

    #[test]
    fn test_validated_max_score() {
        let secret = dummy_secret(50);
        let final_score = calculate_final_score(&secret, true);
        assert_eq!(final_score.get(), 100);
    }

    #[test]
    fn test_severity_validated_aws() {
        let mut secret = dummy_secret(70);
        secret.family = "AWS".into();
        let sev = determine_severity(&secret, true, true);
        assert_eq!(sev, Severity::Crit);
    }

    #[test]
    fn test_severity_high_score() {
        let secret = dummy_secret(85);
        let sev = determine_severity(&secret, false, false);
        assert_eq!(sev, Severity::High);
    }

    #[test]
    fn test_severity_med_score() {
        let secret = dummy_secret(65);
        let sev = determine_severity(&secret, false, false);
        assert_eq!(sev, Severity::Med);
    }

    #[test]
    fn test_severity_low_score() {
        let secret = dummy_secret(40);
        let sev = determine_severity(&secret, false, false);
        assert_eq!(sev, Severity::Low);
    }
    
    #[test]
    fn test_mail_spamability_full_health() {
        let secret = dummy_secret(80);
        
        let health = MailHealth {
            domain: "example.com".into(),
            spf: SpfRecord {
                present: true,
                record: "v=spf1 -all".into(),
                mechanisms: vec![],
                all_policy: AllPolicy::HardFail,
            },
            dkim: DkimStatus {
                has_dkim: true,
                selectors_found: vec!["default".into()],
            },
            dmarc: DmarcRecord {
                present: true,
                record: "v=DMARC1".into(),
                policy: "reject".into(),
                pct: 100,
                rua: vec![],
            },
            dnsbl: DnsblStatus {
                clean: true,
                listed: vec![],
            },
            score: 100,
        };
        
        let mut quota = AggregatedQuota::new("Test");
        quota.daily_remaining = Some(5000);
        quota.rate_limit_per_second = Some(50);
        
        let spam_score = calculate_mail_spamability_score(&secret, true, Some(&health), Some(&quota));
        assert!(spam_score >= 70);
    }
}
