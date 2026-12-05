//! Pipeline producer/workers : 4 étages par URL, fan-out borné, sortie anticipée.

use crate::analyze::ContentType;
use crate::concurrency::ConcurrencyControl;
use crate::config::*;
use crate::crawler_js::JsCrawler;
use crate::dedup::hash_url;
use crate::errors::FetchError;
use crate::fetch::{is_transport, FetchResponse, FingerprintPool};
use crate::gitdump::GitDumper;
use crate::journal::JournalWriter;
use crate::normalize::{normalize_url, registrable_domain};
use crate::paths::PATHS;
use crate::probe;
use crate::report::Reporter;
use crate::score::determine_severity;
use crate::secrets::extract_secrets;
use crate::state::State;
use crate::logger::Logger;
use crate::telegram_send::TelegramWorker;
use crate::types::Finding;
use crate::validate_live;
use crate::waf;
use dashmap::DashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

const CHANNEL_SIZE: usize = 65_536;
const NUM_WORKERS: usize = 256;

/// Nombre d'URLs sondées au démarrage (bissection réseau).
const PROBE_SAMPLES: u64 = 30;
static PROBED: AtomicU64 = AtomicU64::new(0);

pub struct Pipeline {
    pub state: Arc<State>,
    journal: JournalWriter,
    reporter: Reporter,
    fingerprint_pool: FingerprintPool,
    concurrency: ConcurrencyControl,
    telegram_worker: Option<TelegramWorker>,
    telegram_handle: Option<thread::JoinHandle<()>>,
    cancel_token: tokio_util::sync::CancellationToken,
    hosts_paths_done: Arc<DashSet<String>>,
    hosts_probed_done: Arc<DashSet<String>>,
    hosts_git_done: Arc<DashSet<String>>,
    html_pages_per_domain: Arc<dashmap::DashMap<String, AtomicU64>>,
    js_pages_per_domain: Arc<dashmap::DashMap<String, AtomicU64>>,
    logger: Arc<Logger>,
    validation_tx: async_channel::Sender<Finding>,
    checker_state: Arc<validate_live::CheckerState>,
}

impl Pipeline {
    pub fn new(
        run_dir: PathBuf,
        cancel_token: tokio_util::sync::CancellationToken,
        telegram_config: Option<(String, String, String, String)>,
        logger: Arc<Logger>,
    ) -> anyhow::Result<Self> {
        let state = Arc::new(State::new(&run_dir));

        let journal_path = run_dir.join("events.jsonl");
        let journal = JournalWriter::spawn(journal_path)?;

        let findings_path = run_dir.join("findings.jsonl");
        let summary_path = run_dir.join("summary.json");
        let reporter = Reporter::spawn(findings_path, summary_path)?;

        let fingerprint_pool = FingerprintPool::new()?;
        let concurrency = ConcurrencyControl::new();

        let (telegram_worker, telegram_handle, tg_token, tg_chat_id) = if let Some((valid_token, valid_chat_id, invalid_token, invalid_chat_id)) = telegram_config {
            let (worker, handle_valid, _handle_invalid) = TelegramWorker::spawn(
                valid_token.clone(),
                valid_chat_id.clone(),
                invalid_token,
                invalid_chat_id,
            );
            // On ne garde qu'un handle pour simplifier, les 2 seront join plus tard
            (Some(worker), Some(handle_valid), Some(valid_token), Some(valid_chat_id))
        } else {
            (None, None, None, None)
        };

        // Créer le CheckerState avec la config Telegram pour validate_live
        let checker_state = validate_live::CheckerState::new(tg_token, tg_chat_id);

        // Canal de validation temporaire, sera remplacé dans run()
        let (validation_tx, _validation_rx) = async_channel::bounded(1);

        Ok(Self {
            state,
            journal,
            reporter,
            fingerprint_pool,
            concurrency,
            telegram_worker,
            telegram_handle,
            cancel_token,
            hosts_paths_done: Arc::new(DashSet::new()),
            hosts_probed_done: Arc::new(DashSet::new()),
            hosts_git_done: Arc::new(DashSet::new()),
            html_pages_per_domain: Arc::new(dashmap::DashMap::new()),
            js_pages_per_domain: Arc::new(dashmap::DashMap::new()),
            logger,
            validation_tx,
            checker_state,
        })
    }

    pub fn concurrency(&self) -> &ConcurrencyControl {
        &self.concurrency
    }

    /// Lance le pipeline complet : producer + workers.
    pub async fn run(mut self, input_file: PathBuf) -> anyhow::Result<()> {
        let start = Instant::now();

        let (tx, rx) = async_channel::bounded::<(String, u8)>(CHANNEL_SIZE);
        let tx_crawl = tx.clone();

        // === VALIDATION WORKERS ===
        let (tx_validate, rx_validate) = async_channel::bounded::<Finding>(CHANNEL_CAP_VALIDATE);
        self.validation_tx = tx_validate.clone();

        let producer_handle = {
            let cancel = self.cancel_token.clone();
            thread::spawn(move || {
                producer_loop(input_file, tx, cancel);
            })
        };

        let mut workers = JoinSet::new();

        // Spawner les workers de validation
        let validation_worker_count = crate::adapt::validate_workers();
        // Debug: workers validation = {validation_worker_count}
        for _ in 0..validation_worker_count {
            let rx = rx_validate.clone();
            let reporter = self.reporter.clone();
            let journal = self.journal.clone();
            let telegram = self.telegram_worker.clone();
            let cancel = self.cancel_token.clone();
            
            workers.spawn(async move {
                validation_worker_loop(rx, reporter, journal, telegram, cancel).await;
            });
        }

        for _ in 0..NUM_WORKERS {
            let rx_clone = rx.clone();
            let state = Arc::clone(&self.state);
            let journal = self.journal.clone();
            let reporter = self.reporter.clone();
            let pool = self.fingerprint_pool.clone();
            let concurrency = self.concurrency.clone();
            let telegram = self.telegram_worker.clone();
            let cancel = self.cancel_token.clone();
            let hosts_paths_done = Arc::clone(&self.hosts_paths_done);
            let hosts_probed_done = Arc::clone(&self.hosts_probed_done);
            let hosts_git_done = Arc::clone(&self.hosts_git_done);
            let html_pages = Arc::clone(&self.html_pages_per_domain);
            let js_pages = Arc::clone(&self.js_pages_per_domain);
            let tx_crawl_worker = tx_crawl.clone();
            let logger = Arc::clone(&self.logger);
            let validation_tx = tx_validate.clone();
            let checker_state = Arc::clone(&self.checker_state);

            workers.spawn(async move {
                worker_loop(
                    rx_clone,
                    state,
                    journal,
                    reporter,
                    pool,
                    concurrency,
                    telegram,
                    cancel,
                    hosts_paths_done,
                    hosts_probed_done,
                    hosts_git_done,
                    html_pages,
                    js_pages,
                    tx_crawl_worker,
                    logger,
                    validation_tx,
                    checker_state,
                )
                .await;
            });
        }

        let _ = tokio::task::spawn_blocking(move || producer_handle.join()).await;

        drop(tx_crawl);
        drop(tx_validate);

        while workers.join_next().await.is_some() {}

        // Désactiver l'ancien système de summary Telegram - validate_live gère ses propres messages
        // if let Some(tg) = &self.telegram_worker {
        //     let verified = self.state.get_verified();
        //     let timeout = self.state.get_timeout();
        //     let failed = self.state.get_failed();
        //     let vulnerable = self.state.get_vulnerable();
        //     let credentials = self.state.get_credentials();
        //     let elapsed = format!("{}s", start.elapsed().as_secs());
        //     tg.send_summary(verified + timeout + failed, vulnerable, credentials, elapsed);
        //     tg.send_shutdown();
        // }

        if let Some(handle) = self.telegram_handle {
            let _ = handle.join();
        }

        Ok(())
    }
}

/// Producer : lit le fichier ligne par ligne, profondeur 0.
fn producer_loop(
    path: PathBuf,
    tx: async_channel::Sender<(String, u8)>,
    cancel: tokio_util::sync::CancellationToken,
) {
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to open input file: {e}");
            return;
        }
    };

    let reader = BufReader::new(file);

    for line in reader.lines() {
        if cancel.is_cancelled() {
            break;
        }

        let Ok(url) = line else { continue };
        let trimmed = url.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if tx.send_blocking((trimmed.to_string(), 0)).is_err() {
            break;
        }
    }
}

/// Worker de validation : consomme le canal de findings à valider.
async fn validation_worker_loop(
    rx: async_channel::Receiver<Finding>,
    reporter: Reporter,
    journal: JournalWriter,
    telegram: Option<TelegramWorker>,
    cancel: tokio_util::sync::CancellationToken,
) {
    loop {
        let Ok(finding) = rx.recv().await else { 
            break 
        };

        if cancel.is_cancelled() {
            break;
        }

        // Valider avec timeout
        let result = tokio::time::timeout(
            Duration::from_secs(VALIDATE_TIMEOUT_S),
            crate::validate::validate_finding(&finding)
        ).await;

        let validation_result = match result {
            Ok(Some(r)) => r,
            Ok(None) => {
                // Validation inconclusive (timeout réseau, erreur)
                // Malgré tout, envoyer vers Telegram en tant qu'invalide
                journal.log(crate::journal::JournalEvent::FindingValidated {
                    url: finding.url.clone(),
                    family: finding.secret.family.clone(),
                    valid: false,
                    details: "Validation inconclusive".to_string(),
                });
                
                // Créer un ValidationResult par défaut
                crate::types::ValidationResult {
                    valid: false,
                    details: "Validation inconclusive".to_string(),
                    metadata: serde_json::Value::Null,
                }
            }
            Err(_) => {
                // Timeout global
                journal.log(crate::journal::JournalEvent::FindingValidated {
                    url: finding.url.clone(),
                    family: finding.secret.family.clone(),
                    valid: false,
                    details: "Validation timeout".to_string(),
                });
                
                // Créer un ValidationResult par défaut
                crate::types::ValidationResult {
                    valid: false,
                    details: "Validation timeout".to_string(),
                    metadata: serde_json::Value::Null,
                }
            }
        };

        // Journaliser
        journal.log(crate::journal::JournalEvent::FindingValidated {
            url: finding.url.clone(),
            family: finding.secret.family.clone(),
            valid: validation_result.valid,
            details: validation_result.details.clone(),
        });

        // Mettre à jour le finding avec validation
        let mut validated_finding = finding.clone();
        validated_finding.validation = Some(validation_result.clone());

        // Reporter dans findings.jsonl
        reporter.report_finding(validated_finding.clone());

        // NE PLUS envoyer à Telegram ici - validate_live.rs gère déjà l'envoi avec le bon format
        // L'ancien worker Telegram est désactivé pour éviter les doublons
    }
}

/// Worker : reçoit (URL, depth) et applique les 4 étages.
#[allow(clippy::too_many_arguments)]
async fn worker_loop(
    rx: async_channel::Receiver<(String, u8)>,
    state: Arc<State>,
    journal: JournalWriter,
    reporter: Reporter,
    pool: FingerprintPool,
    concurrency: ConcurrencyControl,
    telegram: Option<TelegramWorker>,
    cancel: tokio_util::sync::CancellationToken,
    hosts_paths_done: Arc<DashSet<String>>,
    hosts_probed_done: Arc<DashSet<String>>,
    hosts_git_done: Arc<DashSet<String>>,
    html_pages: Arc<dashmap::DashMap<String, AtomicU64>>,
    js_pages: Arc<dashmap::DashMap<String, AtomicU64>>,
    tx_crawl: async_channel::Sender<(String, u8)>,
    logger: Arc<Logger>,
    validation_tx: async_channel::Sender<Finding>,
    checker_state: Arc<validate_live::CheckerState>,
) {
    loop {
        let Ok((url, depth)) = rx.recv().await else { break };

        if cancel.is_cancelled() {
            break;
        }

        if depth > CRAWLER_MAX_DEPTH {
            continue;
        }

        let normalized = match normalize_url(&url) {
            Ok(n) => n,
            Err(e) => {
                logger.error(format!("Normalization failed for {url}: {e:?}"));
                state.inc_failed();
                continue;
            }
        };

        let parsed_url = match url::Url::parse(&normalized) {
            Ok(u) => u,
            Err(e) => {
                logger.error(format!("URL parsing failed: {e:?}"));
                state.inc_failed();
                continue;
            }
        };

        let hash = hash_url(
            parsed_url.host_str().unwrap_or(""),
            parsed_url.path(),
            parsed_url.query().unwrap_or(""),
        );
        if !state.insert_url(hash) {
            continue;
        }

        let (host, scheme, port) = match extract_host_and_scheme(&normalized) {
            Ok(h) => h,
            Err(e) => {
                logger.error(format!("Host extraction failed for {normalized}: {e:?}"));
                state.inc_failed();
                continue;
            }
        };

        let domain = registrable_domain(&host);

        let base = match port {
            Some(p) => format!("{scheme}://{host}:{p}"),
            None => format!("{scheme}://{host}"),
        };

        journal.log(crate::journal::JournalEvent::UrlSeen {
            url: normalized.clone(),
            host: host.clone(),
            depth,
        });

        // Bissection réseau sur les premières URLs seulement.
        if depth == 0 && PROBED.fetch_add(1, Ordering::Relaxed) < PROBE_SAMPLES {
            crate::netprobe::probe_url(&pool, &journal, &normalized).await;
        }

        let url_result = tokio::time::timeout(
            Duration::from_secs(URL_DEADLINE),
            process_url_with_concurrency(
                &normalized,
                &host,
                &domain,
                &base,
                depth,
                &pool,
                &concurrency,
                &reporter,
                &telegram,
                &state,
                &cancel,
                &hosts_paths_done,
                &hosts_probed_done,
                &hosts_git_done,
                &html_pages,
                &js_pages,
                &tx_crawl,
                &validation_tx,
                &checker_state,
            ),
        )
        .await;

        match url_result {
            Ok(Ok(())) => {
                logger.info(format!("✓ URL processed successfully: {normalized}"));
                state.inc_verified_for_host(&host);
            }
            Ok(Err(())) => {
                logger.warn(format!("✗ URL processing failed: {normalized}"));
                state.inc_failed_for_host(&host);
            }
            Err(_) => {
                logger.warn(format!("⏱ URL timeout: {normalized}"));
                state.inc_timeout_for_host(&host);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_url_with_concurrency(
    normalized: &str,
    host: &str,
    domain: &str,
    base: &str,
    depth: u8,
    pool: &FingerprintPool,
    concurrency: &ConcurrencyControl,
    reporter: &Reporter,
    telegram: &Option<TelegramWorker>,
    state: &Arc<State>,
    cancel: &tokio_util::sync::CancellationToken,
    hosts_paths_done: &Arc<DashSet<String>>,
    hosts_probed_done: &Arc<DashSet<String>>,
    hosts_git_done: &Arc<DashSet<String>>,
    html_pages: &Arc<dashmap::DashMap<String, AtomicU64>>,
    js_pages: &Arc<dashmap::DashMap<String, AtomicU64>>,
    tx_crawl: &async_channel::Sender<(String, u8)>,
    validation_tx: &async_channel::Sender<Finding>,
    checker_state: &Arc<validate_live::CheckerState>,
) -> Result<(), ()> {
    if cancel.is_cancelled() {
        return Err(());
    }

    // OPTIMIZATION: Si ce host a déjà des credentials, arrêter le scan
    if state.has_credentials_for_host(host) {
        return Ok(());
    }

    let mut fail_streak: u32 = 0;

    // === ÉTAGE 1 : PATHS en fan-out borné, une seule fois par domaine ===
    if hosts_paths_done.insert(domain.to_string()) {
        let baseline = fetch_baseline(base, pool, concurrency, host).await;

        let mut set: JoinSet<(String, Result<FetchResponse, FetchError>)> = JoinSet::new();
        let mut idx = 0usize;

        loop {
            while set.len() < PATHS_FANOUT && idx < PATHS.len() {
                if cancel.is_cancelled() || fail_streak >= 10 {
                    break;
                }

                let Some(path) = PATHS.get(idx) else { break };
                idx += 1;
                let full_url = build_path_url(base, path);

                let pool_c = pool.clone();
                let conc_c = concurrency.clone();
                let host_c = host.to_string();

                set.spawn(async move {
                    let r = fetch_limited(&pool_c, &conc_c, &host_c, &full_url).await;
                    (full_url, r)
                });
            }

            if set.is_empty() {
                break;
            }

            let Some(joined) = set.join_next().await else { break };
            let Ok((full_url, result)) = joined else { continue };

            match result {
                Ok(resp) => {
                    let soft_404 = resp.is_success()
                        && baseline
                            .as_ref()
                            .is_some_and(|(len, title)| is_soft_404(&resp, *len, title));

                    // Incrémenter fail_streak sur 4xx/5xx (sauf 403/429) OU sur un 200
                    // soft-404 : dans les deux cas ce n'est pas un résultat exploitable,
                    // et un domaine qui répond 200 soft-404 partout doit pouvoir sortir
                    // tôt comme un domaine qui répond 404 partout (§6-B point 2).
                    if soft_404 || (resp.status >= 400 && resp.status != 403 && resp.status != 429) {
                        fail_streak += 1;
                    } else {
                        fail_streak = 0;
                    }

                    if resp.is_success() && !soft_404 {
                        let text = resp.text().unwrap_or_default();
                        let found_creds = process_secrets(
                            &text,
                            &full_url,
                            host,
                            resp.status,
                            resp.body.len() as u64,
                            reporter,
                            telegram,
                            state,
                            validation_tx,
                            checker_state,
                        );
                        // Arrêter le scan de ce host si credentials trouvés
                        if found_creds {
                            set.abort_all();
                            return Ok(());
                        }
                    }
                }
                Err(e) if is_transport(&e) => fail_streak += 1,
                Err(_) => {}
            }
        }

        set.abort_all();
    }

    // Domaine manifestement mort : on tente le git et on rend la main.
    if fail_streak >= 10 {
        dump_git(base, host, domain, pool, reporter, telegram, state, cancel, hosts_git_done, validation_tx, checker_state).await;
        return Err(());
    }

    // === ÉTAGE 2 : K8S PROBES (une fois par domaine, en parallèle) ===
    if hosts_probed_done.insert(domain.to_string()) {
        fail_streak = 0;
        let scheme = if base.starts_with("https://") { "https" } else { "http" };

        // Paralléliser comme l'étage 1 plutôt qu'un `for ... .await` séquentiel : les
        // ports K8S exotiques (10250/10255/6443/8001/8443) sont souvent filtrés/DROP,
        // et un connect-timeout de 5 s par port en séquentiel pouvait coûter jusqu'à
        // ~60 s/domaine, épuisant `URL_DEADLINE` (§6-B point 4).
        let mut probe_items = probe::generate_probe_items(host, scheme).into_iter();
        let mut set: JoinSet<(String, Result<FetchResponse, FetchError>)> = JoinSet::new();

        loop {
            while set.len() < PROBE_FANOUT {
                if cancel.is_cancelled() || fail_streak >= 10 {
                    break;
                }
                let Some(item) = probe_items.next() else { break };

                let pool_c = pool.clone();
                let conc_c = concurrency.clone();
                let host_c = host.to_string();
                let url_c = item.url;

                set.spawn(async move {
                    let r = fetch_limited(&pool_c, &conc_c, &host_c, &url_c).await;
                    (url_c, r)
                });
            }

            if set.is_empty() {
                break;
            }

            let Some(joined) = set.join_next().await else { break };
            let Ok((item_url, result)) = joined else { continue };

            match result {
                Ok(resp) => {
                    fail_streak = 0;
                    if resp.is_success() {
                        let text = resp.text().unwrap_or_default();
                        let found_creds = process_secrets(
                            &text,
                            &item_url,
                            host,
                            resp.status,
                            resp.body.len() as u64,
                            reporter,
                            telegram,
                            state,
                            validation_tx,
                            checker_state,
                        );
                        if found_creds {
                            set.abort_all();
                            return Ok(());
                        }
                    }
                }
                Err(e) if is_transport(&e) => fail_streak += 1,
                Err(_) => {}
            }
        }

        set.abort_all();
    }

    // === ÉTAGE 3 : CRAWL JS/HTML ===
    match fetch_limited(pool, concurrency, host, normalized).await {
        Ok(resp) if resp.is_success() => {
            let content_type = detect_content_type(&resp, normalized);
            let text = resp.text().unwrap_or_default();

            let found_creds = process_secrets(
                &text,
                normalized,
                host,
                resp.status,
                resp.body.len() as u64,
                reporter,
                telegram,
                state,
                validation_tx,
                checker_state,
            );
            
            if found_creds {
                return Ok(());
            }

            if matches!(content_type, ContentType::Js) {
                let counter = js_pages
                    .entry(domain.to_string())
                    .or_insert_with(|| AtomicU64::new(0));
                if counter.fetch_add(1, Ordering::Relaxed) < CRAWLER_MAX_JS_PER_DOMAIN {
                    if let Ok(urls) = JsCrawler::extract_urls(&text, normalized) {
                        for extracted in urls
                            .iter()
                            .filter(|u| {
                                u.ends_with(".js") || u.ends_with(".mjs") || u.ends_with(".cjs")
                            })
                            .take(15)
                        {
                            if same_host(extracted, host) {
                                let _ = tx_crawl.try_send((extracted.clone(), depth + 1));
                            }
                        }
                    }
                }
            }

            if matches!(content_type, ContentType::Html) {
                let counter = html_pages
                    .entry(domain.to_string())
                    .or_insert_with(|| AtomicU64::new(0));
                if counter.fetch_add(1, Ordering::Relaxed) < CRAWLER_MAX_HTML_PER_DOMAIN {
                    // `extract_links` seul, pas `analyze::analyze` : ce dernier recalcule
                    // `extract_secrets` sur le même texte déjà scanné juste au-dessus, pour
                    // un résultat (`.secrets`) qui n'était de toute façon jamais lu, seul
                    // `.links` l'était (double passe secrets inutile, §6-D point 12).
                    for link in crate::analyze::extract_links(&resp, normalized).into_iter().take(8) {
                        if same_host(&link, host) {
                            let _ = tx_crawl.try_send((link, depth + 1));
                        }
                    }
                }
            }
        }
        Err(e) if is_transport(&e) => return Err(()),
        _ => {}
    }

    // === ÉTAGE 4 : GITDUMP (une fois par domaine) ===
    dump_git(base, host, domain, pool, reporter, telegram, state, cancel, hosts_git_done, validation_tx, checker_state).await;

    Ok(())
}

/// Construit l'URL d'un path candidat en garantissant un unique `/` de séparation,
/// que `path` commence par `/` ou non (les entrées de `paths.rs` sont incohérentes à
/// ce sujet, cf. §6-F point 18). Avant ce correctif, `format!("{base}{}", PATHS[idx])`
/// sur une entrée sans `/` initial (`.env`, `wp-config.php`, `credentials`, ...)
/// produisait `https://host.env` → un host inexistant. Tout le BLOC 1 (haute valeur)
/// de `paths.rs` était inopérant (§6-B point 1, CRITIQUE).
fn build_path_url(base: &str, path: &str) -> String {
    let b = base.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{b}{path}")
    } else {
        format!("{b}/{path}")
    }
}

/// Télécharge et scanne un dépôt .git exposé. Une seule fois par domaine.
#[allow(clippy::too_many_arguments)]
async fn dump_git(
    base: &str,
    host: &str,
    domain: &str,
    pool: &FingerprintPool,
    reporter: &Reporter,
    telegram: &Option<TelegramWorker>,
    state: &Arc<State>,
    cancel: &tokio_util::sync::CancellationToken,
    hosts_git_done: &Arc<DashSet<String>>,
    validation_tx: &async_channel::Sender<Finding>,
    checker_state: &Arc<validate_live::CheckerState>,
) {
    if !hosts_git_done.insert(domain.to_string()) {
        return;
    }

    let started = Instant::now();
    let Ok(mut dumper) = GitDumper::new() else { return };
    let Ok(blobs) = dumper.discover_and_dump(base, pool).await else {
        return;
    };

    for blob in blobs {
        if cancel.is_cancelled() || started.elapsed() > Duration::from_secs(GIT_MAX_DURATION_S) {
            break;
        }

        let full_path = match &blob.commit_sha {
            Some(commit) => {
                let short = commit.get(..7.min(commit.len())).unwrap_or(commit.as_str());
                format!("{base}/{short}/{}", blob.path)
            }
            None => format!("{base}/{}", blob.path),
        };

        let found_creds = process_secrets(
            &blob.content,
            &full_path,
            host,
            200,
            blob.size,
            reporter,
            telegram,
            state,
            validation_tx,
            checker_state,
        );
        
        if found_creds {
            break;
        }
    }
}

async fn fetch_baseline(
    base: &str,
    pool: &FingerprintPool,
    concurrency: &ConcurrencyControl,
    host: &str,
) -> Option<(usize, String)> {
    let hex8 = format!("{:08x}", rand::random::<u32>());
    let url = format!("{base}/zz-{hex8}");

    let _permit = concurrency.acquire(host).await;
    if let Ok(resp) = waf::fetch_with_variants(pool, &url).await {
        let text = resp.text().unwrap_or_default();
        let title = extract_title(&text);
        return Some((text.len(), title));
    }
    None
}

fn is_soft_404(resp: &FetchResponse, baseline_len: usize, baseline_title: &str) -> bool {
    if resp.status != 200 || baseline_len == 0 {
        return false;
    }

    let len = resp.body.len();
    if (len.abs_diff(baseline_len) as f64) > (baseline_len as f64 * 0.1) {
        return false;
    }

    match std::str::from_utf8(&resp.body) {
        Ok(text) => extract_title(text) == baseline_title,
        Err(_) => false,
    }
}

fn extract_title(html: &str) -> String {
    let Some(start) = html.find("<title>") else {
        return String::new();
    };
    let rest = html.get(start + 7..).unwrap_or_default();
    let Some(end) = rest.find("</title>") else {
        return String::new();
    };
    rest.get(..end).unwrap_or_default().trim().to_string()
}

fn same_host(candidate: &str, host: &str) -> bool {
    url::Url::parse(candidate)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

/// Fetch sous permit de concurrence, avec une unique nouvelle tentative sur 429.
///
/// Avant ce correctif, le couple sleep+retry sur 429 vivait dans
/// `waf::fetch_with_variants`, *sous* le permit acquis ici : jusqu'à 10 s de capacité
/// host+global restaient bloqués pour rien pendant l'attente. Le permit est maintenant
/// relâché (fin du bloc) avant le `sleep`, puis réacquis pour la nouvelle tentative
/// (§6-B point 3).
async fn fetch_limited(
    pool: &FingerprintPool,
    concurrency: &ConcurrencyControl,
    host: &str,
    url: &str,
) -> Result<FetchResponse, FetchError> {
    let permit = concurrency.acquire(host).await;
    let started = std::time::Instant::now();
    
    let first = waf::fetch_with_variants(pool, url).await;
    let duration = started.elapsed();

    let scaler = concurrency.scaler();
    scaler.record_sample(crate::autoscale::Sample {
        timeout: matches!(first, Err(FetchError::ConnectTimeout | FetchError::ReadTimeout)),
        duration_ms: duration.as_millis() as u64,
    });

    let retry_delay = match &first {
        Ok(resp) if resp.status == 429 => crate::retry_after::parse(&resp.headers),
        _ => None,
    };

    let Some(delay) = retry_delay else { return first };

    drop(permit);
    tokio::time::sleep(delay).await;
    
    let permit2 = concurrency.acquire(host).await;
    let started2 = std::time::Instant::now();
    
    let second = waf::fetch_with_variants(pool, url).await;
    let duration2 = started2.elapsed();

    scaler.record_sample(crate::autoscale::Sample {
        timeout: matches!(second, Err(FetchError::ConnectTimeout | FetchError::ReadTimeout)),
        duration_ms: duration2.as_millis() as u64,
    });

    drop(permit2);
    second
}

fn extract_host_and_scheme(url: &str) -> anyhow::Result<(String, String, Option<u16>)> {
    let parsed = url::Url::parse(url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("no host"))?
        .to_string();
    let scheme = parsed.scheme().to_string();
    Ok((host, scheme, parsed.port()))
}

#[allow(clippy::too_many_arguments)]
fn process_secrets(
    text: &str,
    url: &str,
    host: &str,
    status: u16,
    size: u64,
    reporter: &Reporter,
    _telegram: &Option<TelegramWorker>,
    state: &Arc<State>,
    validation_tx: &async_channel::Sender<Finding>,
    checker_state: &Arc<validate_live::CheckerState>,
) -> bool {
    // Run the production extraction and validation from validate_live
    // This will handle its own Telegram notifications with the exact format the user wants
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async {
            let _ = validate_live::process_body(checker_state, text, url).await;
        })
    });

    // Keep the existing extraction for pipeline integration and Finding reporting
    let secrets = extract_secrets(text, url, None);
    let mut found_any = false;

    for secret in secrets {
        let dedup_key = format!(
            "{}:{}:{}",
            secret.family,
            hash_value(&secret.field),
            hash_value(&secret.value)
        );
        if !state.insert_secret(crate::dedup::hash_string(&dedup_key)) {
            continue;
        }

        found_any = true;

        // Incrémenter le compteur de credentials trouvés
        state.inc_credentials();
        // Un hôte avec au moins un finding est "vulnérable" (§6-E point 14).
        state.inc_vulnerable_for_host(host);
        // Alimente le panneau "Derniers findings" de l'écran de scan, drainé côté UI
        // dans `App::tick` → jamais peuplé avant ce correctif (§6-E point 17).
        state.push_recent_finding(
            host.to_string(),
            secret.family.clone(),
            crate::secrets::mask_value(&secret.value),
        );

        let finding = Finding {
            url: url.to_string(),
            secret: secret.clone(),
            severity: determine_severity(&secret, false, false),
            status,
            size,
            validation: None,
            mail_from: secret.mail_from.clone(),
        };

        // Validation asynchrone ou envoi Telegram direct
        if crate::validate::should_validate(&finding) {
            if let Err(_err) = validation_tx.try_send(finding.clone()) {
                // Canal sature : repli immediat sans validation
                reporter.report_finding(finding.clone());
                // Don't send via old telegram worker - validate_live handles it
            }
        } else {
            reporter.report_finding(finding.clone());
            // Don't send via old telegram worker - validate_live handles it
        }
    }
    
    found_any
}

fn hash_value(s: &str) -> String {
    blake3::hash(s.as_bytes()).to_hex().to_string()
}

fn detect_content_type(resp: &FetchResponse, url: &str) -> ContentType {
    if let Some(ct) = resp.headers.get("content-type") {
        if let Ok(s) = ct.to_str() {
            if s.contains("html") {
                return ContentType::Html;
            } else if s.contains("json") {
                return ContentType::Json;
            } else if s.contains("javascript") || s.contains("ecmascript") {
                return ContentType::Js;
            }
        }
    }

    if url.ends_with(".js") {
        ContentType::Js
    } else if url.ends_with(".json") {
        ContentType::Json
    } else {
        ContentType::Html
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_path_url_without_leading_slash() {
        // Le cas critique du §6-B point 1 : les entrées de BLOC 1 n'ont pas de `/`.
        assert_eq!(build_path_url("https://host", ".env"), "https://host/.env");
        assert_eq!(build_path_url("https://host", "wp-config.php"), "https://host/wp-config.php");
    }

    #[test]
    fn test_build_path_url_with_leading_slash() {
        assert_eq!(build_path_url("https://host", "/admin"), "https://host/admin");
    }

    #[test]
    fn test_build_path_url_base_with_trailing_slash() {
        assert_eq!(build_path_url("https://host/", "/admin"), "https://host/admin");
        assert_eq!(build_path_url("https://host/", ".env"), "https://host/.env");
    }

    #[test]
    fn test_extract_title_basic() {
        let html = "<html><head><title>Hello World</title></head></html>";
        assert_eq!(extract_title(html), "Hello World");
    }

    #[test]
    fn test_extract_title_missing() {
        assert_eq!(extract_title("<html><body>no title</body></html>"), "");
    }

    #[test]
    fn test_same_host_matches_case_insensitively() {
        assert!(same_host("https://Example.com/path", "example.com"));
        assert!(!same_host("https://other.com/path", "example.com"));
    }

    #[test]
    fn test_extract_host_and_scheme() {
        let (host, scheme, port) = extract_host_and_scheme("https://example.com:8443/path").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(scheme, "https");
        assert_eq!(port, Some(8443));
    }
}

/// Tests d'intégration (Phase 4, §8) : exercent `process_url_with_concurrency` à
/// l'étage 1 (paths) au complet → contre un vrai serveur HTTP local (`wiremock`),
/// sans passer par le TUI.
///
/// `wiremock` vit en `[dev-dependencies]` plutôt que derrière la feature optionnelle
/// `selftest` évoquée dans la passation : `cargo test` seul doit faire tourner ce test
/// sans flag supplémentaire, et un dev-dependency n'est de toute façon jamais compilé
/// dans le binaire livré → même effet pratique que l'option envisagée, sans la
/// complexité de feature-gating. Décision documentée dans AUDIT.md.
#[cfg(test)]
mod wiremock_tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Construit l'environnement minimal nécessaire à un appel direct de
    /// `process_url_with_concurrency`, sans TUI ni fichier d'entrée.
    struct Harness {
        pool: FingerprintPool,
        concurrency: ConcurrencyControl,
        reporter: Reporter,
        state: Arc<State>,
        cancel: tokio_util::sync::CancellationToken,
        hosts_paths_done: Arc<DashSet<String>>,
        hosts_probed_done: Arc<DashSet<String>>,
        hosts_git_done: Arc<DashSet<String>>,
        html_pages: Arc<dashmap::DashMap<String, AtomicU64>>,
        js_pages: Arc<dashmap::DashMap<String, AtomicU64>>,
        tx_crawl: async_channel::Sender<(String, u8)>,
        _rx_crawl: async_channel::Receiver<(String, u8)>,
        validation_tx: async_channel::Sender<Finding>,
        validation_rx: async_channel::Receiver<Finding>,
        _run_dir: tempfile::TempDir,
        findings_path: PathBuf,
    }

    impl Harness {
        fn new() -> Self {
            let run_dir = tempfile::tempdir().expect("tempdir");
            let findings_path = run_dir.path().join("findings.jsonl");
            let summary_path = run_dir.path().join("summary.json");
            let (tx_crawl, rx_crawl) = async_channel::bounded(64);
            let (validation_tx, validation_rx) = async_channel::bounded(64);

            Self {
                pool: FingerprintPool::new().expect("pool"),
                concurrency: ConcurrencyControl::new(),
                reporter: Reporter::spawn(findings_path.clone(), summary_path).expect("reporter"),
                state: Arc::new(State::new(run_dir.path())),
                cancel: tokio_util::sync::CancellationToken::new(),
                hosts_paths_done: Arc::new(DashSet::new()),
                hosts_probed_done: Arc::new(DashSet::new()),
                hosts_git_done: Arc::new(DashSet::new()),
                html_pages: Arc::new(dashmap::DashMap::new()),
                js_pages: Arc::new(dashmap::DashMap::new()),
                tx_crawl,
                _rx_crawl: rx_crawl,
                validation_tx,
                validation_rx,
                _run_dir: run_dir,
                findings_path,
            }
        }

        /// Lit les findings déjà écrits sur disque. Le `Reporter` flush après chaque
        /// ligne (`report.rs::reporter_loop`), un sommeil court suffit à absorber le
        /// léger décalage entre l'envoi sur le channel mpsc et l'écriture disque.
        fn read_findings(&self) -> Vec<serde_json::Value> {
            std::thread::sleep(Duration::from_millis(200));
            let Ok(content) = std::fs::read_to_string(&self.findings_path) else {
                return Vec::new();
            };
            content
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        }
    }

    #[tokio::test]
    async fn smtp_finding_with_mail_from_surfaces_from_env_file() {
        let server = MockServer::start().await;

        let env_body = "MAIL_HOST=smtp.sendgrid.net\n\
                         MAIL_USERNAME=apikey\n\
                         MAIL_PASSWORD=SG.notarealsecretvalue123\n\
                         MAIL_FROM=noreply@acme.test\n";

        Mock::given(method("GET"))
            .and(path("/.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string(env_body))
            .mount(&server)
            .await;
        // Tout le reste (y compris le reste de BLOC 1/2/3 et la baseline soft-404)
        // reçoit un 404 : comportement par défaut de wiremock sans mock correspondant.

        let h = Harness::new();
        let base = server.uri();
        let host = url::Url::parse(&base).unwrap().host_str().unwrap().to_string();
        let domain = host.clone();

        // Étages 2 et 4 non pertinents pour ce test : on les marque déjà faits pour
        // ne pas gonfler artificiellement le nombre de requêtes vers le mock server.
        h.hosts_probed_done.insert(domain.clone());
        h.hosts_git_done.insert(domain.clone());

        // Le résultat global (Ok/Err) n'est pas ce qu'on vérifie ici : avec 1 seul
        // path vivant (`.env`) sur la ~230 de `PATHS`, `fail_streak` dépasse 10 à
        // cause des ~229 autres 404 et le domaine est à juste titre classé "mort" →
        // ce verdict est orthogonal au fait qu'un finding ait déjà été reporté
        // (`process_secrets` écrit immédiatement, indépendamment du verdict final).
        // Ce qu'on prouve ici, c'est (a) du §8 : le finding SMTP avec `mail_from`
        // ressort bel et bien.
        let _ = process_url_with_concurrency(
            &base,
            &host,
            &domain,
            &base,
            0,
            &h.pool,
            &h.concurrency,
            &h.reporter,
            &None,
            &h.state,
            &h.cancel,
            &h.hosts_paths_done,
            &h.hosts_probed_done,
            &h.hosts_git_done,
            &h.html_pages,
            &h.js_pages,
            &h.tx_crawl,
            &h.validation_tx,
        )
        .await;

        // Drainer le canal de validation (pas de worker dans ce test)
        while let Ok(finding) = h.validation_rx.try_recv() {
            h.reporter.report_finding(finding);
        }
        // Attendre que le reporter flush
        tokio::time::sleep(Duration::from_millis(300)).await;

        let findings = h.read_findings();
        let family_is_smtp = |f: &&serde_json::Value| {
            f.get("secret")
                .and_then(|s| s.get("family"))
                .and_then(serde_json::Value::as_str)
                == Some("SMTP")
        };
        let smtp_finding = findings.iter().find(family_is_smtp);
        assert!(smtp_finding.is_some(), "aucun finding SMTP trouvé dans {findings:?}");

        let finding = smtp_finding.unwrap();
        let mail_from = finding.get("mail_from").and_then(serde_json::Value::as_str);
        assert_eq!(mail_from, Some("noreply@acme.test"));
        let secret_mail_from = finding
            .get("secret")
            .and_then(|s| s.get("mail_from"))
            .and_then(serde_json::Value::as_str);
        assert_eq!(secret_mail_from, Some("noreply@acme.test"));
    }

    #[tokio::test]
    async fn all_404_domain_stops_before_exhausting_paths() {
        let server = MockServer::start().await;
        // Aucun mock enregistré : wiremock répond 404 à absolument tout.

        let h = Harness::new();
        let base = server.uri();
        let host = url::Url::parse(&base).unwrap().host_str().unwrap().to_string();
        let domain = host.clone();

        h.hosts_probed_done.insert(domain.clone());
        h.hosts_git_done.insert(domain.clone());

        let result = process_url_with_concurrency(
            &base,
            &host,
            &domain,
            &base,
            0,
            &h.pool,
            &h.concurrency,
            &h.reporter,
            &None,
            &h.state,
            &h.cancel,
            &h.hosts_paths_done,
            &h.hosts_probed_done,
            &h.hosts_git_done,
            &h.html_pages,
            &h.js_pages,
            &h.tx_crawl,
            &h.validation_tx,
        )
        .await;

        // Domaine mort partout : doit être reporté comme échec (sortie anticipée),
        // pas comme un succès.
        assert!(result.is_err());

        let received = server.received_requests().await.unwrap_or_default();
        // §6-B point 2 : la sortie anticipée sur fail_streak doit arrêter le sondage
        // largement avant d'avoir tenté les ~230 entrées de `PATHS`. Marge large pour
        // rester robuste au fan-out (PATHS_FANOUT=16) et à 1 requête de baseline.
        assert!(
            received.len() < 40,
            "{} requêtes envoyées, la sortie anticipée n'a pas fonctionné (PATHS.len()={})",
            received.len(),
            PATHS.len()
        );
    }
}
