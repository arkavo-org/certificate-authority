//! Prometheus text-format metrics for `arkavo-ca` operational readiness.
//!
//! Exports fail-closed rejection counters (`ca_policy_rejected_total`,
//! `ca_envelope_rejected_total`, `mirror_rejected_total`) and live gauges
//! (`ca_issuance_logged_age_seconds`, `ca_log_size`, `ca_mirror_cosigned_size`,
//! `ca_active_landmarks`, `ca_latest_landmark`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

/// Prometheus exposition format 0.0.4 content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Live snapshot of log, mirror, and landmark gauges rendered alongside counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GaugeSnapshot {
    /// Age in seconds of the oldest `state = 'logged'` issuance (`0` when none).
    pub issuance_logged_age_seconds: u64,
    /// Committed issuance log size.
    pub log_size: u64,
    /// Tree size most recently cosigned by the mirror.
    pub mirror_cosigned_size: u64,
    /// Number of currently active (unexpired) landmarks.
    pub active_landmarks: usize,
    /// Most recently allocated landmark number (`0` when none).
    pub latest_landmark: u64,
}

/// Thread-safe operational metrics registry.
#[derive(Debug, Default)]
pub struct CaMetrics {
    policy_rejected: Mutex<BTreeMap<String, u64>>,
    envelope_rejected: Mutex<BTreeMap<String, u64>>,
    mirror_rejected: Mutex<BTreeMap<String, u64>>,
}

impl CaMetrics {
    /// Creates an empty metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments `ca_policy_rejected_total{reason="<reason>"}`.
    pub fn inc_policy_rejected(&self, reason: &str) {
        inc_map(&self.policy_rejected, reason);
    }

    /// Increments `ca_envelope_rejected_total{reason="<reason>"}`.
    pub fn inc_envelope_rejected(&self, reason: &str) {
        inc_map(&self.envelope_rejected, reason);
    }

    /// Increments `mirror_rejected_total{status="<status>"}`.
    pub fn inc_mirror_rejected(&self, status: &str) {
        inc_map(&self.mirror_rejected, status);
    }

    /// Renders all counters and `gauges` in Prometheus text exposition format.
    #[must_use]
    pub fn render_prometheus(&self, gauges: GaugeSnapshot) -> String {
        let mut out = String::with_capacity(1024);

        out.push_str(
            "# HELP ca_policy_rejected_total Total issuance requests rejected by CA policy.\n",
        );
        out.push_str("# TYPE ca_policy_rejected_total counter\n");
        write_labeled_counters(
            &mut out,
            "ca_policy_rejected_total",
            "reason",
            &self.policy_rejected,
        );

        out.push_str("# HELP ca_envelope_rejected_total Total restricted API requests rejected at COSE envelope verification.\n");
        out.push_str("# TYPE ca_envelope_rejected_total counter\n");
        write_labeled_counters(
            &mut out,
            "ca_envelope_rejected_total",
            "reason",
            &self.envelope_rejected,
        );

        out.push_str(
            "# HELP mirror_rejected_total Total mirror publish or landmark upload rejections.\n",
        );
        out.push_str("# TYPE mirror_rejected_total counter\n");
        write_labeled_counters(
            &mut out,
            "mirror_rejected_total",
            "status",
            &self.mirror_rejected,
        );

        out.push_str("# HELP ca_issuance_logged_age_seconds Age in seconds of the oldest un-issued logged row.\n");
        out.push_str("# TYPE ca_issuance_logged_age_seconds gauge\n");
        let _ = writeln!(
            out,
            "ca_issuance_logged_age_seconds {}",
            gauges.issuance_logged_age_seconds
        );

        out.push_str(
            "# HELP ca_log_size Number of committed entries in the authoritative issuance log.\n",
        );
        out.push_str("# TYPE ca_log_size gauge\n");
        let _ = writeln!(out, "ca_log_size {}", gauges.log_size);

        out.push_str("# HELP ca_mirror_cosigned_size Tree size most recently confirmed cosigned by the mirror.\n");
        out.push_str("# TYPE ca_mirror_cosigned_size gauge\n");
        let _ = writeln!(
            out,
            "ca_mirror_cosigned_size {}",
            gauges.mirror_cosigned_size
        );

        out.push_str("# HELP ca_active_landmarks Number of currently unexpired landmarks.\n");
        out.push_str("# TYPE ca_active_landmarks gauge\n");
        let _ = writeln!(out, "ca_active_landmarks {}", gauges.active_landmarks);

        out.push_str("# HELP ca_latest_landmark Most recently allocated landmark number.\n");
        out.push_str("# TYPE ca_latest_landmark gauge\n");
        let _ = writeln!(out, "ca_latest_landmark {}", gauges.latest_landmark);

        out
    }
}

fn inc_map(map: &Mutex<BTreeMap<String, u64>>, key: &str) {
    if let Ok(mut guard) = map.lock() {
        let entry = guard.entry(key.to_owned()).or_insert(0);
        *entry = entry.saturating_add(1);
    }
}

fn write_labeled_counters(
    out: &mut String,
    metric: &str,
    label_key: &str,
    map: &Mutex<BTreeMap<String, u64>>,
) {
    let Ok(guard) = map.lock() else {
        return;
    };
    for (label_val, count) in guard.iter() {
        let escaped = escape_label_value(label_val);
        let _ = writeln!(out, "{metric}{{{label_key}=\"{escaped}\"}} {count}");
    }
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_expected_prometheus_metrics() {
        let metrics = CaMetrics::new();
        metrics.inc_policy_rejected("namespace");
        metrics.inc_policy_rejected("namespace");
        metrics.inc_envelope_rejected("replay");
        metrics.inc_mirror_rejected("403");
        let text = metrics.render_prometheus(GaugeSnapshot {
            issuance_logged_age_seconds: 12,
            log_size: 42,
            mirror_cosigned_size: 40,
            active_landmarks: 3,
            latest_landmark: 5,
        });
        assert!(text.contains("ca_policy_rejected_total{reason=\"namespace\"} 2\n"));
        assert!(text.contains("ca_envelope_rejected_total{reason=\"replay\"} 1\n"));
        assert!(text.contains("mirror_rejected_total{status=\"403\"} 1\n"));
        assert!(text.contains("ca_issuance_logged_age_seconds 12\n"));
        assert!(text.contains("ca_log_size 42\n"));
        assert!(text.contains("ca_mirror_cosigned_size 40\n"));
        assert!(text.contains("ca_active_landmarks 3\n"));
        assert!(text.contains("ca_latest_landmark 5\n"));
    }
}
