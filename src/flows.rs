//! What happened to each request and connection: enough for evidence and summaries, never bodies or header
//! values (spec 00, safety model §5).

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use serde::Serialize;

const KEEP: usize = 10_000;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Flow {
    pub id: u64,
    /// Milliseconds since the proxy started.
    pub at_ms: u64,
    pub host: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    /// `served`, `forwarded`, `rewritten`, `rewrite-skipped`, `failed:<kind>`, `blocked`, `tunnelled`, `refused`, `upstream-error`.
    pub outcome: String,
    pub rule: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Summary {
    pub total: u64,
    pub by_outcome: BTreeMap<String, u64>,
    pub by_rule: BTreeMap<String, u64>,
}

#[derive(Debug)]
pub struct FlowLog {
    started: Instant,
    next_id: u64,
    flows: VecDeque<Flow>,
    summary: Summary,
}

impl Default for FlowLog {
    fn default() -> Self {
        Self { started: Instant::now(), next_id: 1, flows: VecDeque::new(), summary: Summary::default() }
    }
}

/// A flow being built: fill in what's known, then `record` it.
#[derive(Debug, Clone, Default)]
pub struct NewFlow {
    pub host: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub outcome: String,
    pub rule: Option<String>,
}

impl FlowLog {
    pub fn record(&mut self, f: NewFlow, started: Instant) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.summary.total += 1;
        *self.summary.by_outcome.entry(f.outcome.clone()).or_default() += 1;
        if let Some(r) = &f.rule {
            *self.summary.by_rule.entry(r.clone()).or_default() += 1;
        }
        self.flows.push_back(Flow {
            id,
            at_ms: started.duration_since(self.started).as_millis() as u64,
            host: f.host,
            method: f.method,
            path: f.path,
            status: f.status,
            outcome: f.outcome,
            rule: f.rule,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        if self.flows.len() > KEEP {
            self.flows.pop_front();
        }
        id
    }

    pub fn list(&self) -> Vec<Flow> {
        self.flows.iter().cloned().collect()
    }

    pub fn summary(&self) -> Summary {
        self.summary.clone()
    }

    pub fn clear(&mut self) {
        self.flows.clear();
        self.summary = Summary::default();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ids_count_up_the_log_keeps_the_newest_and_clear_resets() {
        let mut log = FlowLog::default();
        let flow = || NewFlow { host: "h".into(), outcome: "served".into(), rule: Some("r".into()), ..Default::default() };
        assert_eq!((log.record(flow(), Instant::now()), log.record(flow(), Instant::now())), (1, 2));
        for _ in 0..KEEP {
            log.record(flow(), Instant::now());
        }
        let list = log.list();
        assert_eq!(list.len(), KEEP);
        assert_eq!(list[0].id, 3, "the oldest two dropped");
        assert_eq!(log.summary().total, KEEP as u64 + 2, "the summary counts everything ever seen");
        assert_eq!(log.summary().by_rule["r"], KEEP as u64 + 2);
        log.clear();
        assert!(log.list().is_empty());
        assert_eq!(log.summary(), Summary::default());
    }
}
