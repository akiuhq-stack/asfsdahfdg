//! Adaptation dynamique des paramètres selon les ressources machine

#![allow(dead_code)]

use std::env;

/// Renvoie la limite de concurrence globale ajustée selon les variables d'environnement.
/// Variables supportées :
/// - LEAKD_CONCURRENCY : override complet
/// - LEAKD_RAM_MB : RAM disponible en MiB pour calcul automatique
pub fn global_concurrency() -> usize {
    if let Ok(val) = env::var("LEAKD_CONCURRENCY") {
        if let Ok(parsed) = val.parse::<usize>() {
            return parsed.clamp(crate::config::CONCURRENCY_MIN, crate::config::CONCURRENCY_MAX);
        }
    }

    // Par défaut : calculé depuis num_cpus (déjà implémenté dans ConcurrencyControl::new)
    (num_cpus::get() * 200).clamp(500, 15_000)
}

/// Renvoie la concurrence per-host ajustée.
pub fn per_host() -> usize {
    if let Ok(val) = env::var("LEAKD_PER_HOST") {
        if let Ok(parsed) = val.parse::<usize>() {
            return parsed.clamp(1, 64);
        }
    }

    crate::config::PER_HOST_CONCURRENCY
}

/// Renvoie le nombre de workers de validation ajusté.
pub fn validate_workers() -> usize {
    if let Ok(val) = env::var("LEAKD_VALIDATE_WORKERS") {
        if let Ok(parsed) = val.parse::<usize>() {
            return parsed.clamp(1, 256);
        }
    }

    32
}
