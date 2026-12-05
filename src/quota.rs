#![allow(dead_code, unused_variables)]

//! Quota aggregation — AWS SES, SendGrid, Mailgun, Twilio quotas unifiés

use crate::errors::ValidationError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedQuota {
    pub provider: String,
    pub daily_limit: Option<u64>,
    pub daily_sent: Option<u64>,
    pub daily_remaining: Option<u64>,
    pub monthly_limit: Option<u64>,
    pub monthly_sent: Option<u64>,
    pub monthly_remaining: Option<u64>,
    pub rate_limit_per_second: Option<u32>,
    pub balance: Option<f64>,
    pub currency: Option<String>,
    pub verified_domains: Vec<String>,
    pub verified_emails: Vec<String>,
    pub extra_metadata: serde_json::Value,
}

impl AggregatedQuota {
    pub fn new(provider: &str) -> Self {
        Self {
            provider: provider.to_string(),
            daily_limit: None,
            daily_sent: None,
            daily_remaining: None,
            monthly_limit: None,
            monthly_sent: None,
            monthly_remaining: None,
            rate_limit_per_second: None,
            balance: None,
            currency: None,
            verified_domains: vec![],
            verified_emails: vec![],
            extra_metadata: serde_json::Value::Null,
        }
    }
    
    pub fn calculate_capacity_score(&self) -> u8 {
        let mut score = 0u8;
        
        if let (Some(remaining), Some(limit)) = (self.daily_remaining, self.daily_limit) {
            if limit > 0 {
                let pct = (remaining as f64 / limit as f64 * 100.0) as u8;
                score = score.saturating_add(pct / 2);
            }
        }
        
        if let Some(rate) = self.rate_limit_per_second {
            if rate >= 100 {
                score = score.saturating_add(30);
            } else if rate >= 50 {
                score = score.saturating_add(20);
            } else if rate >= 10 {
                score = score.saturating_add(10);
            }
        }
        
        if !self.verified_domains.is_empty() {
            score = score.saturating_add(10);
        }
        
        if let Some(balance) = self.balance {
            if balance > 100.0 {
                score = score.saturating_add(10);
            } else if balance > 10.0 {
                score = score.saturating_add(5);
            }
        }
        
        score.min(100)
    }
}

pub async fn aggregate_aws_ses_quota(
    access_key_id: &str,
    secret_access_key: &str,
    region: &str,
) -> Result<AggregatedQuota, ValidationError> {
    // SES quota check removed - now part of full AWS validation
    let mut quota = AggregatedQuota::new("AWS SES");
    quota.extra_metadata = serde_json::json!({});
    
    Ok(quota)
}

pub async fn aggregate_sendgrid_quota(api_key: &str) -> Result<AggregatedQuota, ValidationError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let mut quota = AggregatedQuota::new("SendGrid");
    
    let stats_resp = client
        .get("https://api.sendgrid.com/v3/stats")
        .bearer_auth(api_key)
        .query(&[("limit", "1"), ("aggregated_by", "day")])
        .send()
        .await;
    
    if let Ok(resp) = stats_resp {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(arr) = json.as_array() {
                        if let Some(day) = arr.first() {
                            if let Some(stats) = day.get("stats") {
                                if let Some(arr2) = stats.as_array() {
                                    if let Some(stat) = arr2.first() {
                                        if let Some(metrics) = stat.get("metrics") {
                                            if let Some(requests) = metrics.get("requests").and_then(|v| v.as_u64()) {
                                                quota.daily_sent = Some(requests);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    quota.extra_metadata = json;
                }
            }
        }
    }
    
    Ok(quota)
}

pub async fn aggregate_mailgun_quota(
    api_key: &str,
    domain: &str,
) -> Result<AggregatedQuota, ValidationError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let mut quota = AggregatedQuota::new("Mailgun");
    
    let region_url = if domain.contains(".eu") {
        "https://api.eu.mailgun.net/v3"
    } else {
        "https://api.mailgun.net/v3"
    };
    
    let stats_url = format!("{}/domains/{}/stats/total", region_url, domain);
    
    let resp = client
        .get(&stats_url)
        .basic_auth("api", Some(api_key))
        .query(&[("event", "accepted"), ("duration", "1d")])
        .send()
        .await;
    
    if let Ok(resp) = resp {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(stats) = json.get("stats") {
                        if let Some(arr) = stats.as_array() {
                            if let Some(stat) = arr.first() {
                                if let Some(accepted) = stat.get("accepted") {
                                    if let Some(total) = accepted.get("total").and_then(|v| v.as_u64()) {
                                        quota.daily_sent = Some(total);
                                    }
                                }
                            }
                        }
                    }
                    quota.extra_metadata = json;
                }
            }
        }
    }
    
    quota.verified_domains.push(domain.to_string());
    
    Ok(quota)
}

pub async fn aggregate_twilio_quota(
    account_sid: &str,
    auth_token: &str,
) -> Result<AggregatedQuota, ValidationError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let mut quota = AggregatedQuota::new("Twilio");
    
    let balance_url = format!(
        "https://api.twilio.com/2010-04-01/Accounts/{}/Balance.json",
        account_sid
    );
    
    let resp = client
        .get(&balance_url)
        .basic_auth(account_sid, Some(auth_token))
        .send()
        .await;
    
    if let Ok(resp) = resp {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(balance_str) = json.get("balance").and_then(|v| v.as_str()) {
                        if let Ok(balance) = balance_str.parse::<f64>() {
                            quota.balance = Some(balance);
                        }
                    }
                    if let Some(currency) = json.get("currency").and_then(|v| v.as_str()) {
                        quota.currency = Some(currency.to_string());
                    }
                    quota.extra_metadata = json;
                }
            }
        }
    }
    
    Ok(quota)
}

pub async fn aggregate_brevo_quota(api_key: &str) -> Result<AggregatedQuota, ValidationError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let mut quota = AggregatedQuota::new("Brevo");
    
    let resp = client
        .get("https://api.brevo.com/v3/account")
        .header("api-key", api_key)
        .send()
        .await;
    
    if let Ok(resp) = resp {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(plan) = json.get("plan") {
                        if let Some(arr) = plan.as_array() {
                            for item in arr {
                                if item.get("type").and_then(|v| v.as_str()) == Some("email") {
                                    if let Some(credits) = item.get("credits").and_then(|v| v.as_u64()) {
                                        quota.monthly_limit = Some(credits);
                                    }
                                    if let Some(credits_used) = item.get("creditsUsed").and_then(|v| v.as_u64()) {
                                        quota.monthly_sent = Some(credits_used);
                                        quota.monthly_remaining = Some(
                                            quota.monthly_limit.unwrap_or(0).saturating_sub(credits_used)
                                        );
                                    }
                                }
                            }
                        }
                    }
                    quota.extra_metadata = json;
                }
            }
        }
    }
    
    Ok(quota)
}

pub async fn aggregate_postmark_quota(server_token: &str) -> Result<AggregatedQuota, ValidationError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let mut quota = AggregatedQuota::new("Postmark");
    
    let resp = client
        .get("https://api.postmarkapp.com/servers")
        .header("X-Postmark-Server-Token", server_token)
        .send()
        .await;
    
    if let Ok(resp) = resp {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(servers) = json.get("Servers") {
                        if let Some(arr) = servers.as_array() {
                            if let Some(server) = arr.first() {
                                if let Some(rate) = server.get("SendingRateLimit").and_then(|v| v.as_u64()) {
                                    quota.rate_limit_per_second = Some(rate as u32);
                                }
                            }
                        }
                    }
                    quota.extra_metadata = json;
                }
            }
        }
    }
    
    Ok(quota)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capacity_score_full() {
        let mut quota = AggregatedQuota::new("Test");
        quota.daily_limit = Some(10000);
        quota.daily_sent = Some(1000);
        quota.daily_remaining = Some(9000);
        quota.rate_limit_per_second = Some(100);
        quota.verified_domains.push("example.com".into());
        quota.balance = Some(150.0);
        
        let score = quota.calculate_capacity_score();
        assert!(score >= 70);
    }
    
    #[test]
    fn test_capacity_score_low() {
        let mut quota = AggregatedQuota::new("Test");
        quota.daily_limit = Some(100);
        quota.daily_sent = Some(90);
        quota.daily_remaining = Some(10);
        
        let score = quota.calculate_capacity_score();
        assert!(score < 50);
    }
}
