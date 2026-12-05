//! Helpers HTTP partagés pour validation

use std::time::Duration;

pub async fn probe(url: &str, headers: &[(&str, &str)]) -> Option<super::ValidationResult> {
    let mut req = wreq::Client::new().get(url);
    for (key, value) in headers {
        req = req.header(*key, *value);
    }
    let resp = tokio::time::timeout(Duration::from_secs(8), req.send())
        .await
        .ok()?
        .ok()?;
    Some(match resp.status().as_u16() {
        200..=299 => super::ValidationResult::valid(),
        401 | 403 | 404 => super::ValidationResult::invalid("refuse"),
        429 => super::ValidationResult::invalid("inconclusive"),
        code if code >= 500 => super::ValidationResult::invalid("inconclusive"),
        _ => super::ValidationResult::invalid("refuse"),
    })
}

pub fn basic(user: &str, pass: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}
