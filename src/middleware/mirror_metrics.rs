//! How the copies to each mirror ended, per route and mirror.
//!
//! One counter set per `(route, mirror)` for the whole process, held by the
//! routes that copy to it and by the copies under way: a reload rebuilding an
//! unchanged route gets the counters it had, and a mirror that leaves the
//! configuration stops being exported once its last copy has ended.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// How a copy to a mirror ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    /// The mirror's response headers came back, whatever their status.
    Answered,
    /// The copy failed: no backend, an address that is no URI, a connection
    /// or protocol error.
    Error,
    /// No answer within the copy's timeout.
    Timeout,
    /// Not sent: too many copies were under way already.
    Busy,
}

impl CopyOutcome {
    pub const ALL: [CopyOutcome; 4] = [
        CopyOutcome::Answered,
        CopyOutcome::Error,
        CopyOutcome::Timeout,
        CopyOutcome::Busy,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CopyOutcome::Answered => "answered",
            CopyOutcome::Error => "error",
            CopyOutcome::Timeout => "timeout",
            CopyOutcome::Busy => "busy",
        }
    }
}

/// The counters of one `(route, mirror)`.
#[derive(Debug, Default)]
pub struct MirrorCopies {
    counts: [AtomicU64; 4],
}

impl MirrorCopies {
    pub fn count(&self, outcome: CopyOutcome) {
        self.counts[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self, outcome: CopyOutcome) -> u64 {
        self.counts[outcome as usize].load(Ordering::Relaxed)
    }
}

type Key = (String, String);

fn registry() -> &'static Mutex<HashMap<Key, Weak<MirrorCopies>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<Key, Weak<MirrorCopies>>>> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// The counters of `mirror` on `route`: those already held, if any route or
/// copy still holds them.
pub fn copies_for(route: &str, mirror: &str) -> Arc<MirrorCopies> {
    let mut registry = registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = (route.to_string(), mirror.to_string());
    if let Some(copies) = registry.get(&key).and_then(Weak::upgrade) {
        return copies;
    }
    registry.retain(|_, copies| copies.strong_count() > 0);
    let copies = Arc::default();
    registry.insert(key, Arc::downgrade(&copies));
    copies
}

/// The counts of one `(route, mirror)`, at a scrape.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CopiesSnapshot {
    pub route: String,
    pub mirror: String,
    pub answered: u64,
    pub error: u64,
    pub timeout: u64,
    pub busy: u64,
}

impl CopiesSnapshot {
    pub fn get(&self, outcome: CopyOutcome) -> u64 {
        match outcome {
            CopyOutcome::Answered => self.answered,
            CopyOutcome::Error => self.error,
            CopyOutcome::Timeout => self.timeout,
            CopyOutcome::Busy => self.busy,
        }
    }
}

/// The counts of every `(route, mirror)` still held, by route then mirror.
pub fn snapshot() -> Vec<CopiesSnapshot> {
    let registry = registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut out: Vec<CopiesSnapshot> = registry
        .iter()
        .filter_map(|((route, mirror), copies)| {
            let copies = copies.upgrade()?;
            Some(CopiesSnapshot {
                route: route.clone(),
                mirror: mirror.clone(),
                answered: copies.get(CopyOutcome::Answered),
                error: copies.get(CopyOutcome::Error),
                timeout: copies.get(CopyOutcome::Timeout),
                busy: copies.get(CopyOutcome::Busy),
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.route, &a.mirror).cmp(&(&b.route, &b.mirror)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts_of(route: &str) -> Vec<CopiesSnapshot> {
        snapshot()
            .into_iter()
            .filter(|s| s.route == route)
            .collect()
    }

    #[test]
    fn a_rebuilt_route_keeps_its_counters() {
        let old = copies_for("mirror-metrics-rebuilt", "next");
        old.count(CopyOutcome::Answered);
        old.count(CopyOutcome::Busy);
        // The new route table is built while the old one still serves.
        let new = copies_for("mirror-metrics-rebuilt", "next");
        drop(old);
        new.count(CopyOutcome::Answered);
        let counts = counts_of("mirror-metrics-rebuilt");
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[0].answered, 2);
        assert_eq!(counts[0].busy, 1);
        assert_eq!(counts[0].error, 0);
    }

    #[test]
    fn a_mirror_is_retired_after_its_last_copy() {
        let route = copies_for("mirror-metrics-retired", "next");
        // A copy under way holds the counters past the route's removal.
        let copy = Arc::clone(&route);
        drop(route);
        copy.count(CopyOutcome::Timeout);
        assert_eq!(counts_of("mirror-metrics-retired")[0].timeout, 1);
        drop(copy);
        assert!(counts_of("mirror-metrics-retired").is_empty());
    }

    #[test]
    fn mirrors_of_a_route_count_apart() {
        let a = copies_for("mirror-metrics-apart", "a");
        let b = copies_for("mirror-metrics-apart", "b");
        a.count(CopyOutcome::Error);
        let counts = counts_of("mirror-metrics-apart");
        assert_eq!(counts.len(), 2);
        assert_eq!((counts[0].mirror.as_str(), counts[0].error), ("a", 1));
        assert_eq!((counts[1].mirror.as_str(), counts[1].error), ("b", 0));
        drop(b);
    }
}
