//! Configuration centralisée — toutes les constantes du système

#![allow(dead_code)]

use std::time::Duration;

// ═══════════════════════════════════════════════════════════════════════════
// RÉSEAU — TIMEOUTS
// ═══════════════════════════════════════════════════════════════════════════

pub const FETCH_TIMEOUT_CONNECT_S: u64 = 5;
pub const FETCH_TIMEOUT_TLS_S: u64 = 8;
pub const FETCH_TIMEOUT_HEADERS_S: u64 = 15;
pub const FETCH_TIMEOUT_BODY_S: u64 = 45;
pub const FETCH_TIMEOUT_TOTAL_S: u64 = 30;

pub const fn fetch_timeout_connect() -> Duration {
    Duration::from_secs(FETCH_TIMEOUT_CONNECT_S)
}

pub const fn fetch_timeout_tls() -> Duration {
    Duration::from_secs(FETCH_TIMEOUT_TLS_S)
}

pub const fn fetch_timeout_headers() -> Duration {
    Duration::from_secs(FETCH_TIMEOUT_HEADERS_S)
}

pub const fn fetch_timeout_body() -> Duration {
    Duration::from_secs(FETCH_TIMEOUT_BODY_S)
}

pub const fn fetch_timeout_total() -> Duration {
    Duration::from_secs(FETCH_TIMEOUT_TOTAL_S)
}

// ═══════════════════════════════════════════════════════════════════════════
// RÉSEAU — POOL ET CONCURRENCE
// ═══════════════════════════════════════════════════════════════════════════

pub const POOL_MAX_IDLE_PER_HOST: usize = 64;
pub const POOL_IDLE_TIMEOUT_S: u64 = 90;
pub const H2_KEEPALIVE_INTERVAL_S: u64 = 20;
pub const H2_KEEPALIVE_PING_S: u64 = 10;
pub const H2_WINDOW_SIZE: u32 = 1_048_576; // 1 MiB

pub const CONCURRENCY_MIN: usize = 64;
pub const CONCURRENCY_MAX: usize = 4096;
pub const CONCURRENCY_RAM_DIVISOR: usize = 40; // threads = ram_mb / 40

pub const RATE_LIMIT_DEFAULT_RPS: u32 = 25;
pub const RATE_LIMIT_JITTER_MIN_MS: u64 = 40;
pub const RATE_LIMIT_JITTER_MAX_MS: u64 = 180;

// ═══════════════════════════════════════════════════════════════════════════
// RÉSEAU — BACKOFF ET RETRY
// ═══════════════════════════════════════════════════════════════════════════

pub const BACKOFF_BASE_MS: u64 = 250;
pub const BACKOFF_MAX_MS: u64 = 30_000;
pub const BACKOFF_MAX_RETRIES: u8 = 6;

pub const CIRCUIT_BREAKER_FAILURE_THRESHOLD: u16 = 15;
pub const CIRCUIT_BREAKER_PAUSE_S: u64 = 60;

// ═══════════════════════════════════════════════════════════════════════════
// RÉSEAU — TAILLES CORPS
// ═══════════════════════════════════════════════════════════════════════════

pub const BODY_MAX_HTML_BYTES: usize = 8_388_608; // 8 MiB
pub const BODY_MAX_JSON_BYTES: usize = 8_388_608; // 8 MiB
pub const BODY_MAX_JS_BYTES: usize = 33_554_432; // 32 MiB
pub const BODY_MAX_GIT_OBJECT_BYTES: usize = 4_194_304; // 4 MiB
/// Plafond pour tout le reste (pas de Content-Type reconnu). Aligné sur l'ancien
/// `LIMIT_DEFAULT` de `body_limits.rs`, qui vivait dupliqué et désaligné localement
/// (§6-C point 9).
pub const BODY_MAX_DEFAULT_BYTES: usize = 5_242_880; // 5 MiB

// ═══════════════════════════════════════════════════════════════════════════
// RÉSEAU — AIMD
// ═══════════════════════════════════════════════════════════════════════════

pub const AIMD_START: u16 = 4;
pub const AIMD_INCREMENT_PER_N_SUCCESS: u16 = 50;
pub const AIMD_MIN: u16 = 1;
pub const AIMD_MAX: u16 = 64;

// ═══════════════════════════════════════════════════════════════════════════
// PIPELINE — CAPACITÉS CANAUX
// ═══════════════════════════════════════════════════════════════════════════

pub const CHANNEL_CAP_MIN: usize = 256;
pub const CHANNEL_CAP_MAX: usize = 16_384;
pub const CHANNEL_CAP_MULTIPLIER: usize = 4; // threads * 4

pub const CHANNEL_CAP_GIT: usize = 32;
pub const CHANNEL_CAP_VALIDATE: usize = 2048;
pub const CHANNEL_CAP_TELEGRAM: usize = 256;

pub const SCHEDULER_QUEUE_CAP: usize = 16_384;

pub const PER_HOST_CONCURRENCY: usize = 8;
pub const URL_DEADLINE: u64 = 60; // seconds
pub const PATHS_FANOUT: usize = 16;
/// Nombre de sondes K8S générées par `probe::generate_probe_items` (fixe : 3 + 2 + 4 +
/// 1 + 2 ports). Fan-out dédié pour paralléliser l'étage 2 comme l'étage 1 (§6-B point 4).
pub const PROBE_FANOUT: usize = 12;

// ═══════════════════════════════════════════════════════════════════════════
// DÉDUP ET HASH
// ═══════════════════════════════════════════════════════════════════════════

pub const HASH_OUTPUT_BYTES: usize = 16; // 128 bits
pub const DEDUP_SHARD_COUNT: usize = 128;

// ═══════════════════════════════════════════════════════════════════════════
// JOURNAL ET CHECKPOINT
// ═══════════════════════════════════════════════════════════════════════════

pub const JOURNAL_FLUSH_INTERVAL_MS: u64 = 200;
pub const JOURNAL_FLUSH_BATCH_SIZE: usize = 1000;

pub const CHECKPOINT_INTERVAL_S: u64 = 30;

// ═══════════════════════════════════════════════════════════════════════════
// CRAWLER JS
// ═══════════════════════════════════════════════════════════════════════════

pub const CRAWLER_MAX_DEPTH: u8 = 2;
pub const CRAWLER_MAX_PAGES_PER_HOST: u64 = 500;
pub const CRAWLER_MAX_HTML_PER_DOMAIN: u64 = 8;
pub const CRAWLER_MAX_JS_PER_DOMAIN: u64 = 11;

// ═══════════════════════════════════════════════════════════════════════════
// BRUTE
// ═══════════════════════════════════════════════════════════════════════════

pub const BRUTE_EXTENSIONS: &[&str] = &[
    ".env", ".json", ".yaml", ".yml", ".bak", ".old", ".sql", ".zip", ".tar.gz",
    ".log", ".txt", ".xml", ".ini", ".conf", "~", ".swp",
];

// ═══════════════════════════════════════════════════════════════════════════
// GIT DUMPER
// ═══════════════════════════════════════════════════════════════════════════

pub const GIT_MAX_SIZE_BYTES: u64 = 209_715_200; // 200 MiB
pub const GIT_MAX_OBJECTS: usize = 3000;
pub const GIT_MAX_DURATION_S: u64 = 30;
pub const GIT_BLOB_MAX_SIZE: usize = 2_097_152; // 2 MiB
/// Budget de requêtes pour la phase de découverte (`GitDumper::discover`).
pub const GIT_DISCOVERY_BUDGET: usize = 8;
/// Nombre de préfixes de sous-répertoires sondés quand `/.git` n'est pas à la racine.
/// Réduit de 6 à 3 : ce sondage ne s'exécute que si les 4 `TEST_PATHS` racine ont
/// échoué sans 404 concluant, et coûte une requête par préfixe (§6-C point 7).
pub const GIT_SUBDIR_PROBE_LIMIT: usize = 3;
/// Plafonds par tier appliqués lors du téléchargement final des blobs.
pub const GIT_TIER0_MAX_OBJECTS: usize = 80;
pub const GIT_TIER1_MAX_OBJECTS: usize = 80;
/// Cumul d'octets de blobs téléchargés par domaine, toutes tiers confondues.
/// Déplacé depuis une constante locale de `gitdump.rs` (§6-C point 8).
pub const GIT_BLOB_CUMULATIVE_MAX_BYTES: usize = 8_388_608; // 8 MiB

// ═══════════════════════════════════════════════════════════════════════════
// SECRETS
// ═══════════════════════════════════════════════════════════════════════════

pub const SECRET_MIN_ENTROPY: f64 = 3.8;
pub const SECRET_MIN_LENGTH: usize = 8;

pub const SECRET_SCORE_THRESHOLD_IGNORE: u8 = 20;
pub const SECRET_SCORE_THRESHOLD_VALIDATE: u8 = 70;

// ═══════════════════════════════════════════════════════════════════════════
// VALIDATION
// ═══════════════════════════════════════════════════════════════════════════

pub const VALIDATE_TIMEOUT_S: u64 = 12;
pub const VALIDATE_MAX_REQUESTS_PER_CRED: u8 = 4;

// ═══════════════════════════════════════════════════════════════════════════
// TELEGRAM
// ═══════════════════════════════════════════════════════════════════════════

pub const TELEGRAM_RATE_LIMIT_MSG_PER_MIN: u32 = 20;
pub const TELEGRAM_GROUP_WINDOW_S: u64 = 60;
pub const TELEGRAM_MAX_MESSAGE_CHARS: usize = 4000;
pub const TELEGRAM_RETRY_COUNT: u8 = 3;

// ═══════════════════════════════════════════════════════════════════════════
// DISQUE
// ═══════════════════════════════════════════════════════════════════════════

pub const DISK_QUOTA_DEFAULT_BYTES: u64 = 2_147_483_648; // 2 GiB

// ═══════════════════════════════════════════════════════════════════════════
// DNS
// ═══════════════════════════════════════════════════════════════════════════

pub const DNS_CACHE_POSITIVE_S: u64 = 300; // 5 min
pub const DNS_CACHE_NEGATIVE_S: u64 = 30;

// ═══════════════════════════════════════════════════════════════════════════
// PROXY
// ═══════════════════════════════════════════════════════════════════════════

pub const PROXY_FAILURE_THRESHOLD: u8 = 3;
pub const PROXY_REINTEGRATION_DELAY_S: u64 = 600; // 10 min
pub const PROXY_STICKY_REQUESTS: u8 = 5;

// ═══════════════════════════════════════════════════════════════════════════
// WAF
// ═══════════════════════════════════════════════════════════════════════════

pub const WAF_BASELINE_REQUESTS: u8 = 3;
pub const WAF_FRAGILE_HOST_RPS: u32 = 2;
pub const WAF_FRAGILE_HOST_BLOCK_THRESHOLD: u8 = 3;
/// Budget de variantes de bypass par host. Réduit de 100 à 20 : les variantes ne sont
/// désormais tentées que sur les chemins à valeur (§6-C point 6), donc beaucoup plus
/// rarement déclenchées — un budget élevé n'avait plus d'utilité et ne faisait que
/// retarder la détection d'un host hostile.
pub const WAF_VARIANT_BUDGET_PER_HOST: usize = 20;

// ═══════════════════════════════════════════════════════════════════════════
// OBSERVABILITÉ
// ═══════════════════════════════════════════════════════════════════════════

pub const STATS_INTERVAL_DEFAULT_S: u64 = 5;
