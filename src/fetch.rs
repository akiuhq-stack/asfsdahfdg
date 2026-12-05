//! Client HTTP avec repli de schéma, plafond de body et classification d'erreurs.

use crate::body_limits::get_body_limit;
use crate::errors::FetchError;
use crate::headers_inject;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use futures_util::StreamExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::timeout;
use wreq::Client;

const CONNECT_TIMEOUT_S: u64 = 4;
const READ_TIMEOUT_S: u64 = 10;
const MARGIN_S: u64 = 2;
const ATTEMPT_BUDGET_S: u64 = CONNECT_TIMEOUT_S + READ_TIMEOUT_S + MARGIN_S;
const ENVELOPE_BUDGET_S: u64 = 2 * ATTEMPT_BUDGET_S + 4;

/// Quatre profils d'empreinte basiques.
///
/// `wreq::Emulation::default()` et des constantes comme `Chrome131`/`Firefox133`
/// n'existent pas dans `wreq=6.0.0-rc.31` (vérifié dans le registre local, voir
/// AUDIT.md) : la seule construction qui compile est `.builder().build(Group)`.
/// `Group` ne contient aucun préréglage de fingerprint navigateur (c'est un
/// identifiant de partitionnement de pool de connexions, cf. `group.rs` du crate) —
/// sans la crate `wreq-util` (nouvelle dépendance, interdite par la règle 2), les 4
/// profils restent fonctionnellement identiques. Le round-robin dans `next_client`
/// répartit quand même les connexions sur 4 pools indépendants.
fn profiles() -> Vec<wreq::Emulation> {
    vec![
        wreq::Emulation::builder().build(wreq::Group::default()),
        wreq::Emulation::builder().build(wreq::Group::default()),
        wreq::Emulation::builder().build(wreq::Group::default()),
        wreq::Emulation::builder().build(wreq::Group::default()),
    ]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Https,
    Http,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => "http",
        }
    }
}

/// Pool de clients + cache de schéma viable par hôte.
pub struct FingerprintPool {
    clients: Vec<Client>,
    counter: Arc<AtomicUsize>,
    scheme_cache: Arc<DashMap<String, Scheme>>,
}

impl FingerprintPool {
    pub fn new() -> Result<Self, FetchError> {
        let profiles = profiles();
        let mut clients = Vec::with_capacity(profiles.len());

        for profile in profiles {
            let client = Client::builder()
                .emulation(profile)
                .cookie_store(true)
                .redirect(wreq::redirect::Policy::limited(3))
                .timeout(Duration::from_secs(ENVELOPE_BUDGET_S))
                .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_S))
                .pool_max_idle_per_host(32)
                .pool_idle_timeout(Duration::from_secs(90))
                .tcp_keepalive(Duration::from_secs(30))
                .tcp_nodelay(true)
                .brotli(true)
                .gzip(true)
                .deflate(true)
                .build()
                .map_err(|e| FetchError::HttpError(e.to_string()))?;
            clients.push(client);
        }

        Ok(Self {
            clients,
            counter: Arc::new(AtomicUsize::new(0)),
            scheme_cache: Arc::new(DashMap::new()),
        })
    }

    /// Point d'entrée unique. Décide du schéma, avec repli HTTPS -> HTTP.
    pub async fn fetch(&self, url: &str) -> Result<FetchResponse, FetchError> {
        let parsed = url::Url::parse(url)
            .map_err(|e| FetchError::HttpError(format!("url invalide: {e}")))?;

        let host = parsed
            .host_str()
            .ok_or_else(|| FetchError::HttpError("host absent".into()))?
            .to_ascii_lowercase();

        let scheme_known = self.scheme_cache.contains_key(&host);
        let budget = if scheme_known {
            Duration::from_secs(ATTEMPT_BUDGET_S)
        } else {
            Duration::from_secs(ENVELOPE_BUDGET_S)
        };

        let started = Instant::now();

        if let Some(known) = self.scheme_cache.get(&host).map(|v| *v) {
            let remaining = budget.saturating_sub(started.elapsed());
            return timeout(remaining, self.fetch_with(parsed, known)).await
                .map_err(|_| FetchError::ConnectTimeout)?;
        }

        let https_start = Instant::now();
        let https_budget = Duration::from_secs(ATTEMPT_BUDGET_S);
        let https_err = match timeout(https_budget, self.fetch_with(parsed.clone(), Scheme::Https)).await {
            Ok(Ok(resp)) => {
                self.scheme_cache.insert(host, Scheme::Https);
                return Ok(resp);
            }
            Ok(Err(e)) if is_transport(&e) => e,
            Ok(Err(e)) => return Err(e),
            Err(_) => FetchError::ConnectTimeout,
        };

        let elapsed_https = https_start.elapsed();
        let remaining = budget.saturating_sub(started.elapsed()).saturating_sub(elapsed_https);
        let http_budget = Duration::from_secs(ATTEMPT_BUDGET_S).min(remaining);

        match timeout(http_budget, self.fetch_with(parsed, Scheme::Http)).await {
            Ok(Ok(resp)) => {
                self.scheme_cache.insert(host, Scheme::Http);
                Ok(resp)
            }
            Ok(Err(_)) | Err(_) => Err(https_err),
        }
    }

    async fn fetch_with(
        &self,
        mut url: url::Url,
        scheme: Scheme,
    ) -> Result<FetchResponse, FetchError> {
        url.set_scheme(scheme.as_str())
            .map_err(|()| FetchError::HttpError("schéma invalide".into()))?;

        let host = url.host_str().unwrap_or_default().to_string();
        let target = url.to_string();
        // Inliné depuis l'ancien `next_client()` : `&self.clients[idx]` indexait
        // brutalement un `Vec` jamais vide en pratique (rempli dans `new()`), mais
        // `clippy::indexing_slicing` (deny) l'interdit quand même (§6-A table).
        let idx = self.counter.fetch_add(1, Ordering::Relaxed) % self.clients.len();
        let client = self
            .clients
            .get(idx)
            .ok_or_else(|| FetchError::HttpError("pool vide".into()))?;

        let mut req = client
            .get(target.as_str())
            .header("X-Forwarded-For", headers_inject::random_xff())
            .header(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            .header("Accept-Language", "en-US,en;q=0.9");

        if let Some(referer) = headers_inject::referer_for(&host) {
            req = req.header("Referer", referer);
        }

        let response = timeout(Duration::from_secs(ATTEMPT_BUDGET_S), req.send())
            .await
            .map_err(|_| FetchError::ConnectTimeout)?
            .map_err(classify_wreq_error)?;

        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let content_length = response.content_length();

        let limit = get_body_limit(headers.get("content-type").and_then(|v| v.to_str().ok()));
        let body = read_body_limited(response, limit).await?;

        if status < 400 {
            headers_inject::remember_ok(&host, target.as_str());
        }

        Ok(FetchResponse {
            status,
            headers,
            body,
            content_length,
        })
    }
}

/// Lit le corps en flux et s'arrête dès que le plafond est atteint.
///
/// Avant ce correctif, `response.bytes()` bufferisait le corps *entier* avant toute
/// troncature : sur un endpoint qui répond avec un corps énorme (ou infini), le
/// réseau n'était jamais coupé plus tôt que la fin de la réponse (§6-D point 10).
/// `bytes_stream()` (feature `stream` de `wreq`, déjà épinglé à `=6.0.0-rc.31` —
/// activer une feature d'une dépendance existante n'est pas une nouvelle dépendance,
/// règle 2) permet d'arrêter de lire dès que `limit` est atteint : le flux restant
/// n'est jamais consommé.
async fn read_body_limited(response: wreq::Response, limit: usize) -> Result<Bytes, FetchError> {
    let mut stream = response.bytes_stream();
    let mut out = BytesMut::new();

    let accumulate = async {
        while out.len() < limit {
            match stream.next().await {
                Some(Ok(chunk)) => {
                    let remaining = limit - out.len();
                    if chunk.len() <= remaining {
                        out.extend_from_slice(&chunk);
                    } else {
                        out.extend_from_slice(chunk.get(..remaining).unwrap_or(&chunk));
                        break; // plafond atteint : on arrête de lire le flux ici.
                    }
                }
                Some(Err(e)) => return Err(FetchError::HttpError(e.to_string())),
                None => break, // corps terminé avant d'atteindre la limite.
            }
        }
        Ok(())
    };

    timeout(Duration::from_secs(READ_TIMEOUT_S), accumulate)
        .await
        .map_err(|_| FetchError::ReadTimeout)??;

    Ok(out.freeze())
}

impl Clone for FingerprintPool {
    fn clone(&self) -> Self {
        Self {
            clients: self.clients.clone(),
            counter: Arc::clone(&self.counter),
            scheme_cache: Arc::clone(&self.scheme_cache),
        }
    }
}

pub struct FetchResponse {
    pub status: u16,
    pub headers: wreq::header::HeaderMap,
    pub body: Bytes,
    /// Jamais lu ailleurs actuellement (le code s'appuie sur `body.len()` après
    /// troncature) — gardé pour les appelants qui voudraient distinguer "corps
    /// tronqué" de "corps complet" via `Content-Length` d'origine. Documenté comme
    /// mort dans AUDIT.md plutôt que supprimé.
    #[allow(dead_code)]
    pub content_length: Option<u64>,
}

impl FetchResponse {
    pub fn bytes(&self) -> Result<Bytes, FetchError> {
        Ok(self.body.clone())
    }

    /// Toujours décodé, jamais d'échec : une page latin-1 ne doit pas
    /// annuler l'extraction de secrets.
    pub fn text(&self) -> Result<String, FetchError> {
        Ok(String::from_utf8_lossy(&self.body).into_owned())
    }

    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Non utilisé actuellement (seul `is_success`/`status` brut sont inspectés dans
    /// `pipeline.rs`) — gardé comme complément symétrique d'API, documenté mort dans
    /// AUDIT.md.
    #[allow(dead_code)]
    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.status)
    }

    #[allow(dead_code)]
    pub fn is_server_error(&self) -> bool {
        self.status >= 500
    }
}

/// Erreur de transport : justifie un repli de schéma et compte dans le fail_streak.
pub fn is_transport(e: &FetchError) -> bool {
    matches!(
        e,
        FetchError::ConnectTimeout
            | FetchError::ReadTimeout
            | FetchError::ConnectionReset
            | FetchError::DnsFailure(_)
            | FetchError::TlsError(_)
    )
}

fn classify_wreq_error(err: wreq::Error) -> FetchError {
    let msg = err.to_string();
    let low = msg.to_ascii_lowercase();

    if low.contains("dns")
        || low.contains("resolve")
        || low.contains("name or service")
        || low.contains("failed to lookup")
        || low.contains("nodename")
    {
        return FetchError::DnsFailure(msg);
    }
    if low.contains("tls")
        || low.contains("handshake")
        || low.contains("certificate")
        || low.contains("invalidcertificate")
    {
        return FetchError::TlsError(msg);
    }
    if err.is_timeout() {
        return FetchError::ReadTimeout;
    }
    if err.is_connect() {
        return FetchError::ConnectTimeout;
    }
    if let Some(status) = err.status() {
        let code = status.as_u16();
        return match code {
            403 => FetchError::Forbidden,
            404 => FetchError::NotFound,
            429 => FetchError::RateLimited,
            500..=599 => FetchError::ServerError(code),
            _ => FetchError::HttpError(msg),
        };
    }
    FetchError::HttpError(msg)
}