//! Extracteur de credentials provider-aware avec regroupement intelligent

use crate::secrets_patterns::{ProviderSpec, PROVIDERS, PROVIDER_HOST_ONLY, KNOWN_DRIVERS};
use crate::types::Secret;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct ProviderSignals {
    pub driver: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub from: Option<String>,
    pub encryption: Option<String>,
    pub api_key: Option<String>,
    pub secret: Option<String>,
    pub domain: Option<String>,
    pub anchor_line: usize,
}

#[derive(Debug, Clone)]
pub struct ProviderRecord {
    pub provider: String,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_user: Option<String>,
    pub smtp_pass: Option<String>,
    pub api_key: Option<String>,
    pub secret: Option<String>,
    pub domain: Option<String>,
    pub mail_from: Option<String>,
    pub encryption: Option<String>,
    pub conflict: bool,
    pub unpaired: bool,
    pub score: u8,
    pub line: usize,
    pub url: String,
    pub context: String,
}

pub struct ProviderExtractor {
    content: String,
    url: String,
    lines: Vec<(usize, String)>,
}

impl ProviderExtractor {
    pub fn new(content: &str, url: &str) -> Self {
        let lines: Vec<(usize, String)> = content
            .lines()
            .enumerate()
            .map(|(i, line)| (i, line.to_string()))
            .collect();

        Self {
            content: content.to_string(),
            url: url.to_string(),
            lines,
        }
    }

    pub fn extract(&self) -> Vec<ProviderRecord> {
        let mut records = Vec::new();
        
        // 1. Détecter tous les drivers
        let drivers = self.extract_drivers();
        
        // 2. Pour chaque driver détecté, créer un record
        for (line, driver) in &drivers {
            if let Some(record) = self.build_record_from_driver(*line, driver) {
                records.push(record);
            }
        }
        
        // 3. Si aucun driver, chercher des hosts connus
        if records.is_empty() {
            let hosts = self.extract_known_hosts();
            for (line, host, provider_id) in hosts {
                if let Some(record) = self.build_record_from_host(line, &host, &provider_id) {
                    records.push(record);
                }
            }
        }
        
        // 4. Si toujours rien, chercher des clés provider
        if records.is_empty() {
            let keys = self.extract_provider_keys();
            for (line, key_value, provider_id) in keys {
                if let Some(record) = self.build_record_from_key(line, &key_value, &provider_id) {
                    records.push(record);
                }
            }
        }
        
        records
    }

    fn extract_drivers(&self) -> Vec<(usize, String)> {
        let re = Regex::new(r#"(?i)(?:MAIL_DRIVER|MAIL_MAILER|MAILER|MAIL_TRANSPORT)\s*[:=]\s*['"]?([a-zA-Z0-9_-]+)['"]?"#)
            .unwrap();
        
        let mut drivers = Vec::new();
        for (idx, line) in &self.lines {
            if let Some(cap) = re.captures(line) {
                if let Some(m) = cap.get(1) {
                    let driver = m.as_str().to_ascii_lowercase();
                    if KNOWN_DRIVERS.contains(&driver.as_str()) {
                        drivers.push((*idx, driver));
                    }
                }
            }
        }
        drivers
    }

    fn extract_known_hosts(&self) -> Vec<(usize, String, String)> {
        let re = Regex::new(r#"(?i)(?:MAIL_HOST|SMTP_HOST)\s*[:=]\s*['"]?([a-zA-Z0-9.-]+)['"]?"#)
            .unwrap();
        
        let mut hosts = Vec::new();
        for (idx, line) in &self.lines {
            if let Some(cap) = re.captures(line) {
                if let Some(m) = cap.get(1) {
                    let host = m.as_str().to_ascii_lowercase();
                    
                    // Chercher dans PROVIDERS
                    for provider in PROVIDERS {
                        if provider.smtp_hosts.iter().any(|h| host.contains(h)) {
                            hosts.push((*idx, host.clone(), provider.id.to_string()));
                            break;
                        }
                    }
                    
                    // Chercher dans PROVIDER_HOST_ONLY
                    for (provider_id, provider_hosts) in PROVIDER_HOST_ONLY {
                        if provider_hosts.iter().any(|h| host.contains(h)) {
                            hosts.push((*idx, host.clone(), provider_id.to_string()));
                            break;
                        }
                    }
                }
            }
        }
        hosts
    }

    fn extract_provider_keys(&self) -> Vec<(usize, String, String)> {
        let mut keys = Vec::new();
        
        for provider in PROVIDERS {
            let pattern = provider.value_pattern;
            if let Ok(re) = Regex::new(pattern) {
                for (idx, line) in &self.lines {
                    for cap in re.captures_iter(line) {
                        if let Some(m) = cap.get(0) {
                            keys.push((*idx, m.as_str().to_string(), provider.id.to_string()));
                        }
                    }
                }
            }
        }
        
        keys
    }

    fn build_record_from_driver(&self, anchor_line: usize, driver: &str) -> Option<ProviderRecord> {
        // Trouver le provider correspondant au driver
        let provider_spec = PROVIDERS.iter()
            .find(|p| p.driver_aliases.contains(&driver))?;
        
        // Collecter les signaux dans une fenêtre de 20 lignes
        let signals = self.collect_signals(anchor_line, 20);
        
        // Vérifier qu'on a au minimum des credentials
        if !self.has_minimum_credentials(&signals, provider_spec) {
            return None;
        }
        
        // Construire le record
        self.build_record(provider_spec, signals, anchor_line, false)
    }

    fn build_record_from_host(&self, anchor_line: usize, host: &str, provider_id: &str) -> Option<ProviderRecord> {
        let provider_spec = PROVIDERS.iter()
            .find(|p| p.id == provider_id)
            .or_else(|| {
                // Provider host-only: créer un record SMTP_CONFIG
                None
            });
        
        let signals = self.collect_signals(anchor_line, 20);
        
        if let Some(spec) = provider_spec {
            if !self.has_minimum_credentials(&signals, spec) {
                return None;
            }
            self.build_record(spec, signals, anchor_line, false)
        } else {
            // Provider host-only
            self.build_smtp_config_record(signals, anchor_line, provider_id)
        }
    }

    fn build_record_from_key(&self, anchor_line: usize, _key_value: &str, provider_id: &str) -> Option<ProviderRecord> {
        let provider_spec = PROVIDERS.iter()
            .find(|p| p.id == provider_id)?;
        
        let signals = self.collect_signals(anchor_line, 20);
        
        if !self.has_minimum_credentials(&signals, provider_spec) {
            return None;
        }
        
        self.build_record(provider_spec, signals, anchor_line, false)
    }

    fn collect_signals(&self, anchor: usize, window: usize) -> ProviderSignals {
        let start = anchor.saturating_sub(window);
        let end = (anchor + window).min(self.lines.len());
        
        let mut signals = ProviderSignals {
            anchor_line: anchor,
            ..Default::default()
        };
        
        for i in start..end {
            let line = &self.lines[i].1;
            
            if signals.driver.is_none() {
                signals.driver = extract_driver_value(line);
            }
            if signals.host.is_none() {
                signals.host = extract_mail_host(line);
            }
            if signals.port.is_none() {
                signals.port = extract_mail_port(line);
            }
            if signals.user.is_none() {
                signals.user = extract_mail_user(line);
            }
            if signals.pass.is_none() {
                signals.pass = extract_mail_pass(line);
            }
            if signals.from.is_none() {
                signals.from = extract_mail_from(line);
            }
            if signals.encryption.is_none() {
                signals.encryption = extract_encryption(line);
            }
        }
        
        signals
    }

    fn has_minimum_credentials(&self, signals: &ProviderSignals, _spec: &ProviderSpec) -> bool {
        // Minimum: une clé API OU user+pass
        signals.api_key.is_some() || (signals.user.is_some() && signals.pass.is_some())
    }

    fn build_record(&self, spec: &ProviderSpec, signals: ProviderSignals, line: usize, conflict: bool) -> Option<ProviderRecord> {
        let mut score = spec.base_score;
        
        // Validation host
        if let Some(ref host) = signals.host {
            if spec.smtp_hosts.iter().any(|h| host.contains(h)) {
                score += 10;
            } else {
                // Vérifier si c'est le host d'un autre provider
                for other_provider in PROVIDERS {
                    if other_provider.id != spec.id && other_provider.smtp_hosts.iter().any(|h| host.contains(h)) {
                        score = score.saturating_sub(15);
                        // conflict = true; // Sera géré par le caller
                        break;
                    }
                }
            }
        }
        
        // Check paire obligatoire
        let unpaired = if spec.require_pair.is_some() {
            signals.secret.is_none()
        } else {
            false
        };
        
        if unpaired {
            score = score.saturating_sub(25);
        } else if spec.require_pair.is_some() && signals.secret.is_some() {
            score += 10;
        }
        
        let context = format!("{} config from line {}", spec.id, line);
        
        Some(ProviderRecord {
            provider: spec.id.to_string(),
            smtp_host: signals.host,
            smtp_port: signals.port,
            smtp_user: signals.user,
            smtp_pass: signals.pass,
            api_key: signals.api_key,
            secret: signals.secret,
            domain: signals.domain,
            mail_from: signals.from,
            encryption: signals.encryption,
            conflict,
            unpaired,
            score,
            line,
            url: self.url.clone(),
            context,
        })
    }

    fn build_smtp_config_record(&self, signals: ProviderSignals, line: usize, provider_hint: &str) -> Option<ProviderRecord> {
        if signals.user.is_none() || signals.pass.is_none() {
            return None;
        }
        
        let context = format!("SMTP_CONFIG ({})", provider_hint);
        
        Some(ProviderRecord {
            provider: "SMTP_CONFIG".to_string(),
            smtp_host: signals.host,
            smtp_port: signals.port,
            smtp_user: signals.user,
            smtp_pass: signals.pass,
            api_key: None,
            secret: None,
            domain: None,
            mail_from: signals.from,
            encryption: signals.encryption,
            conflict: false,
            unpaired: false,
            score: 70,
            line,
            url: self.url.clone(),
            context,
        })
    }
}

// Fonctions d'extraction individuelles
fn extract_driver_value(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_DRIVER|MAIL_MAILER|MAILER)\s*[:=]\s*['"]?([a-zA-Z0-9_-]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_ascii_lowercase())
}

fn extract_mail_host(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_HOST|SMTP_HOST)\s*[:=]\s*['"]?([a-zA-Z0-9.-]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_mail_port(line: &str) -> Option<u16> {
    let re = Regex::new(r#"(?i)(?:MAIL_PORT|SMTP_PORT)\s*[:=]\s*['"]?(\d{2,5})['"]?"#).ok()?;
    re.captures(line)?.get(1)?.as_str().parse().ok()
}

fn extract_mail_user(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_USERNAME|SMTP_USER|SMTP_USERNAME)\s*[:=]\s*['"]?([^\s"'<>]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_mail_pass(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_PASSWORD|SMTP_PASS|SMTP_PASSWORD)\s*[:=]\s*['"]?([^\s"']+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_mail_from(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_FROM_ADDRESS|MAIL_FROM)\s*[:=]\s*['"]?([^\s"']+@[^\s"']+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_encryption(line: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)(?:MAIL_ENCRYPTION)\s*[:=]\s*['"]?([a-z]+)['"]?"#).ok()?;
    re.captures(line)?.get(1).map(|m| m.as_str().to_string())
}
