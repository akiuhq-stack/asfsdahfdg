//! Controleur adaptatif de concurrence

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use parking_lot::Mutex;

const WINDOW_SIZE: usize = 200;
const MIN_LIMIT: usize = 16;
const MAX_LIMIT: usize = 2048;
const MIN_PER_HOST: usize = 2;
const MAX_PER_HOST: usize = 8;

#[derive(Debug, Clone)]
pub struct Sample {
    pub timeout: bool,
    pub duration_ms: u64,
}

pub struct AutoScaler {
    limit: Arc<AtomicUsize>,
    per_host: Arc<AtomicUsize>,
    window: Arc<Mutex<Vec<Sample>>>,
    manual_override: bool,
    active_hosts: Arc<AtomicUsize>,
}

impl AutoScaler {
    pub fn new() -> Self {
        let cores = num_cpus::get();
        let initial = (4 * cores).clamp(32, 128);

        let manual = std::env::var("LEAKD_CONCURRENCY").is_ok()
            || std::env::var("LEAKD_PER_HOST").is_ok();

        let limit = if manual {
            crate::adapt::global_concurrency()
        } else {
            initial
        };

        let per_host = if manual {
            crate::adapt::per_host()
        } else {
            4
        };

        Self {
            limit: Arc::new(AtomicUsize::new(limit)),
            per_host: Arc::new(AtomicUsize::new(per_host)),
            window: Arc::new(Mutex::new(Vec::with_capacity(WINDOW_SIZE))),
            manual_override: manual,
            active_hosts: Arc::new(AtomicUsize::new(1)),
        }
    }

    pub fn get_limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn get_per_host(&self) -> usize {
        self.per_host.load(Ordering::Relaxed)
    }

    pub fn record_sample(&self, sample: Sample) {
        if self.manual_override {
            return;
        }

        let mut window = self.window.lock();
        window.push(sample);

        if window.len() >= WINDOW_SIZE {
            self.adjust_from_window(&window);
            window.clear();
        }
    }

    #[allow(dead_code)]
    pub fn set_active_hosts(&self, count: usize) {
        self.active_hosts.store(count.max(1), Ordering::Relaxed);
    }

    fn adjust_from_window(&self, samples: &[Sample]) {
        let total = samples.len();
        let timeouts = samples.iter().filter(|s| s.timeout).count();
        let timeout_rate = (timeouts as f64 / total as f64) * 100.0;

        let current = self.limit.load(Ordering::Relaxed);
        let new_limit = if timeout_rate < 3.0 {
            (current + current.max(8) / 4).min(MAX_LIMIT)
        } else if timeout_rate > 35.0 {
            ((current as f64 * 0.5) as usize).max(MIN_LIMIT)
        } else if timeout_rate > 10.0 {
            ((current as f64 * 0.75) as usize).max(MIN_LIMIT)
        } else {
            current
        };

        if new_limit != current {
            self.limit.store(new_limit, Ordering::Relaxed);
        }

        let hosts = self.active_hosts.load(Ordering::Relaxed);
        let derived = ((new_limit as f64 / hosts as f64).ceil() as usize)
            .clamp(MIN_PER_HOST, MAX_PER_HOST);
        self.per_host.store(derived, Ordering::Relaxed);
    }

    pub fn get_window_timeout_rate(&self) -> f64 {
        let window = self.window.lock();
        if window.is_empty() {
            return 0.0;
        }
        let timeouts = window.iter().filter(|s| s.timeout).count();
        (timeouts as f64 / window.len() as f64) * 100.0
    }

    pub fn get_window_p95(&self) -> u64 {
        let window = self.window.lock();
        if window.is_empty() {
            return 0;
        }
        let mut durations: Vec<u64> = window.iter().map(|s| s.duration_ms).collect();
        durations.sort_unstable();
        let idx = ((durations.len() as f64 * 0.95) as usize).min(durations.len() - 1);
        durations.get(idx).copied().unwrap_or(0)
    }
}

impl Clone for AutoScaler {
    fn clone(&self) -> Self {
        Self {
            limit: Arc::clone(&self.limit),
            per_host: Arc::clone(&self.per_host),
            window: Arc::clone(&self.window),
            manual_override: self.manual_override,
            active_hosts: Arc::clone(&self.active_hosts),
        }
    }
}

pub struct ThrottleGuard(Arc<AtomicU64>);

impl ThrottleGuard {
    pub fn new(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ThrottleGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn acquire_throttle(scaler: &AutoScaler, in_flight: &Arc<AtomicU64>) -> ThrottleGuard {
    loop {
        let current = in_flight.load(Ordering::Relaxed);
        let limit = scaler.get_limit() as u64;
        if current < limit {
            return ThrottleGuard::new(Arc::clone(in_flight));
        }
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;
    }
}
