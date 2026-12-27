//! Optional diagnostics and forensics engine for Power Fastboot.
//!
//! M1 defines the stable data structures and placeholder entry points for
//! M2 `expdb` ring-buffer analysis and AEE fault fingerprinting.

use serde::{Deserialize, Serialize};

/// Severity classification of a detected fault fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultSeverity {
    Info,
    Warning,
    Error,
    Fatal,
}

/// Fingerprint identifying a known bootloader or kernel fault signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultFingerprint {
    pub id: String,
    pub subsystem: String,
    pub summary: String,
    pub severity: FaultSeverity,
    pub matched_patterns: Vec<String>,
}

/// Ring-buffer health summary for a MediaTek `expdb` partition dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpdbRingStatus {
    /// Total bytes inspected.
    pub total_bytes: usize,
    /// Estimated boot counter recorded in the ring, if decoded.
    pub boot_count: Option<u32>,
    /// True when the bootloader stopped writing new crash records (e.g. 10-boot cap).
    pub write_stopped: bool,
}

/// Top-level diagnostic report returned by `pfb-diag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagReport {
    pub device_serial: Option<String>,
    pub mode: Option<String>,
    pub ring_status: Option<ExpdbRingStatus>,
    pub fingerprints: Vec<FaultFingerprint>,
    pub notes: Vec<String>,
}

/// M1 placeholder analyzer for raw `expdb` dumps.
///
/// Full 2 MiB `expdb` ring parsing, 10-boot write-stop detection, and AEE fault
/// fingerprinting are scheduled for M2.
pub fn analyze_expdb_stub(raw: &[u8]) -> DiagReport {
    DiagReport {
        device_serial: None,
        mode: None,
        ring_status: Some(ExpdbRingStatus {
            total_bytes: raw.len(),
            boot_count: None,
            write_stopped: false,
        }),
        fingerprints: Vec::new(),
        notes: vec![
            "M1 skeleton: full expdb ring-buffer and AEE fault fingerprint analysis lands in M2."
                .to_string(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_report_records_length_and_note() {
        let report = analyze_expdb_stub(&[0u8; 4096]);
        assert_eq!(report.ring_status.as_ref().unwrap().total_bytes, 4096);
        assert!(!report.ring_status.as_ref().unwrap().write_stopped);
        assert!(report.fingerprints.is_empty());
        assert_eq!(report.notes.len(), 1);
    }
}
