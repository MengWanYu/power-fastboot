//! Pure-Rust MediaTek `expdb` & AEE forensics engine for Power Fastboot (`mtk-diag`).
//!
//! Analyzes 2 MiB `expdb` circular log buffers (`log_emmc_header` magic `0x785690EF`),
//! reconstructs chronological wraparound order, detects `PL_LOG_STORE` 10-boot
//! write-stop conditions, extracts recent boot log tails, and classifies structured
//! fault fingerprints (RGU WDT, EL2/EL1 abort, kernel panic, LK assert, AVB verify).

use serde::{Deserialize, Serialize};

/// Magic signature of MediaTek `log_emmc_header` in the trailing 4 KiB of the 2 MiB ring.
pub const LOG_EMMC_SIG: u32 = 0x7856_90EF;

/// Size of the trailing `log_emmc_header` block (4 KiB).
pub const RING_HEADER_SIZE: usize = 0x1000;

/// Default byte offset of the 2 MiB PL/LK log tail inside a 128 MiB `expdb` partition.
pub const DEFAULT_EXPDB_TAIL_OFFSET: u64 = 0x07E0_0000;

/// Default size of the PL/LK circular log tail (2 MiB).
pub const DEFAULT_EXPDB_TAIL_SIZE: u64 = 0x0020_0000;

/// MediaTek `PL_LOG_STORE` stops persisting new logs after 10 consecutive non-Android boots.
pub const PL_LOG_STORE_MAX_BOOTS: u32 = 10;

/// Severity classification of a detected fault fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultSeverity {
    Info,
    Warning,
    Error,
    Fatal,
}

/// Structured fault fingerprint extracted from `expdb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultFingerprint {
    pub code: String,
    pub severity: FaultSeverity,
    pub title: String,
    pub evidence: Vec<String>,
    pub hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_ref: Option<String>,
}

/// One chronological boot segment detected inside the `expdb` ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSegment {
    pub index: usize,
    pub offset: usize,
    pub region: String,
    pub is_latest: bool,
    pub has_fault: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rgu_status: Option<String>,
}

/// Ring-buffer metadata and health summary for an `expdb` dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpdbRingStatus {
    pub total_bytes: usize,
    pub ring_size: usize,
    pub has_mtk_header: bool,
    pub write_offset: usize,
    pub wrapped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uart_flag: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emmc_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_count: Option<u32>,
    pub write_stopped: bool,
}

/// Top-level diagnostic report produced by [`analyze_expdb`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub healthy: bool,
    pub ring_status: ExpdbRingStatus,
    pub boot_segments: Vec<BootSegment>,
    pub latest_log_tail: Vec<String>,
    pub key_events: Vec<String>,
    pub fingerprints: Vec<FaultFingerprint>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
struct RingHeader {
    ring_size: usize,
    write_offset: usize,
    wrapped: bool,
    uart_flag: u32,
    emmc_index: u32,
}

fn parse_ring_header(raw: &[u8]) -> Option<RingHeader> {
    if raw.len() < RING_HEADER_SIZE * 2 || raw.len() % RING_HEADER_SIZE != 0 {
        return None;
    }
    let hdr_off = raw.len() - RING_HEADER_SIZE;
    let sig = u32::from_le_bytes(raw[hdr_off..hdr_off + 4].try_into().ok()?);
    let write_off = u32::from_le_bytes(raw[hdr_off + 4..hdr_off + 8].try_into().ok()?) as usize;
    let uart_flag = u32::from_le_bytes(raw[hdr_off + 8..hdr_off + 12].try_into().ok()?);
    let emmc_index = u32::from_le_bytes(raw[hdr_off + 12..hdr_off + 16].try_into().ok()?);

    if sig != LOG_EMMC_SIG || write_off > hdr_off {
        return None;
    }
    let wrapped = write_off > 0 && raw[write_off..hdr_off].iter().any(|&b| b != 0);
    Some(RingHeader {
        ring_size: hdr_off,
        write_offset: write_off,
        wrapped,
        uart_flag,
        emmc_index,
    })
}

fn find_all_bytes(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut pos = 0usize;
    while pos + needle.len() <= haystack.len() {
        if let Some(rel) = haystack[pos..]
            .windows(needle.len())
            .position(|w| w == needle)
        {
            let idx = pos + rel;
            hits.push(idx);
            pos = idx + needle.len();
        } else {
            break;
        }
    }
    hits
}

fn chrono_key(off: usize, write_off: usize, ring_size: usize, wrapped: bool) -> usize {
    if wrapped && ring_size > 0 {
        (off + ring_size - write_off) % ring_size
    } else {
        off
    }
}

fn extract_line(data: &[u8], pos: usize) -> String {
    let start_search = pos.saturating_sub(96);
    let ls = data[start_search..pos]
        .iter()
        .rposition(|&b| b == b'\n' || b == 0)
        .map(|i| start_search + i + 1)
        .unwrap_or(start_search);
    let end_search = (pos + 180).min(data.len());
    let le = data[pos..end_search]
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .map(|i| pos + i)
        .unwrap_or(end_search);
    sanitize_ascii(&data[ls..le])
}

fn sanitize_ascii(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().min(160));
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
        } else if b == b'\t' {
            out.push(' ');
        }
        if out.len() >= 160 {
            break;
        }
    }
    out.trim().to_string()
}

fn extract_tail_lines(data: &[u8], max_lines: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut end = data.len();
    while end > 0 && lines.len() < max_lines {
        while end > 0 && (data[end - 1] == 0 || data[end - 1] == b'\n' || data[end - 1] == b'\r') {
            end -= 1;
        }
        if end == 0 {
            break;
        }
        let start = data[..end]
            .iter()
            .rposition(|&b| b == b'\n' || b == 0)
            .map(|i| i + 1)
            .unwrap_or(0);
        let line = sanitize_ascii(&data[start..end]);
        if !line.is_empty() {
            lines.push(line);
        }
        end = start;
    }
    lines.reverse();
    lines
}

fn parse_rgu_nonzero(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("rst from wdt")
        || lower.contains("spm_wdt")
        || lower.contains("wdt_by_pass_pw")
    {
        return true;
    }
    if let Some(idx) = lower.find("g_rgu_status:") {
        let rest = lower[idx + "g_rgu_status:".len()..].trim();
        let token = rest.split_whitespace().next().unwrap_or("");
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != 'x');
        let val = if let Some(hex) = trimmed.strip_prefix("0x") {
            u64::from_str_radix(hex, 16).ok()
        } else {
            u64::from_str_radix(trimmed, 16).ok()
        };
        return matches!(val, Some(v) if v != 0);
    }
    false
}

/// Analyze a raw `expdb` dump (2 MiB ring tail or arbitrary slice) and produce a [`DiagReport`].
pub fn analyze_expdb(raw: &[u8]) -> DiagReport {
    let mut notes = Vec::new();
    let mut fingerprints = Vec::new();

    if raw.is_empty() || raw.iter().all(|&b| b == 0 || b == 0xFF) {
        fingerprints.push(FaultFingerprint {
            code: "EXPDB_EMPTY".into(),
            severity: FaultSeverity::Info,
            title: "expdb buffer is empty (all 0x00 or 0xFF)".into(),
            evidence: vec![format!(
                "inspected {} bytes with no printable log data",
                raw.len()
            )],
            hint: "No crash or bootloader logs have been recorded yet.".into(),
            doc_ref: None,
        });
        return DiagReport {
            device_serial: None,
            mode: None,
            healthy: true,
            ring_status: ExpdbRingStatus {
                total_bytes: raw.len(),
                ring_size: raw.len(),
                has_mtk_header: false,
                write_offset: 0,
                wrapped: false,
                uart_flag: None,
                emmc_index: None,
                boot_count: Some(0),
                write_stopped: false,
            },
            boot_segments: Vec::new(),
            latest_log_tail: Vec::new(),
            key_events: Vec::new(),
            fingerprints,
            notes,
        };
    }

    let (data, ring_size, write_off, wrapped, has_mtk_header, uart_flag, emmc_index) = if let Some(
        hdr,
    ) =
        parse_ring_header(raw)
    {
        if hdr.wrapped {
            notes.push(format!(
                    "Ring wrapped around 0x{:06X}: chronological order is [0x{:06X}..0x{:06X}) (pre-wrap) -> [0x000000..0x{:06X}) (post-wrap).",
                    hdr.ring_size, hdr.write_offset, hdr.ring_size, hdr.write_offset
                ));
        }
        (
            &raw[..hdr.ring_size],
            hdr.ring_size,
            hdr.write_offset,
            hdr.wrapped,
            true,
            Some(hdr.uart_flag),
            Some(hdr.emmc_index),
        )
    } else {
        notes.push(
            "No MTK log_emmc_header (0x785690EF) at tail; using physical file offset order.".into(),
        );
        (raw, raw.len(), 0, false, false, None, None)
    };

    // Identify chronological boot segments.
    let mut boot_starts = find_all_bytes(data, b"parse g_rgu_status:");
    if boot_starts.is_empty() {
        boot_starts = find_all_bytes(data, b"PL_LOG_STORE:sram->sig");
    }
    if boot_starts.is_empty() {
        boot_starts = find_all_bytes(data, b"[RGU]");
    }
    boot_starts.sort_by_key(|&off| chrono_key(off, write_off, ring_size, wrapped));
    let boot_keys: Vec<usize> = boot_starts
        .iter()
        .map(|&off| chrono_key(off, write_off, ring_size, wrapped))
        .collect();
    let latest_boot_idx = boot_starts.len();

    let boot_id_for = |off: usize| -> usize {
        if boot_keys.is_empty() {
            return 0;
        }
        let ck = chrono_key(off, write_off, ring_size, wrapped);
        let mut bid = 0usize;
        for (i, &bk) in boot_keys.iter().enumerate() {
            if bk <= ck {
                bid = i + 1;
            } else {
                break;
            }
        }
        bid
    };

    // Collect chronological key timeline events.
    let timeline_tags: &[&[u8]] = &[
        b"[AB] ab_suffix:",
        b"rollback to",
        b"parse g_rgu_status:",
        b"[RGU]",
        b"HALT: action",
        b"panic (",
        b"Kernel panic",
        b"BUG:",
        b"data fault:",
        b"data abort",
        b"ASSERT FAILED",
        b"avb_slot_verify",
        b"kedump: skip due to expdb has data",
    ];
    let mut timeline: Vec<(usize, usize, String)> = Vec::new();
    for tag in timeline_tags {
        for off in find_all_bytes(data, tag) {
            let line = extract_line(data, off);
            if !line.is_empty() {
                timeline.push((chrono_key(off, write_off, ring_size, wrapped), off, line));
            }
        }
    }
    timeline.sort_by_key(|&(ck, off, _)| (ck, off));
    let key_events: Vec<String> = timeline
        .iter()
        .rev()
        .take(20)
        .rev()
        .map(|(_, off, line)| format!("0x{off:06X}: {line}"))
        .collect();

    // Helper to collect evidence for a group of patterns.
    let scan_patterns = |patterns: &[&[u8]]| -> Vec<(usize, usize, String)> {
        let mut hits = Vec::new();
        for pat in patterns {
            for off in find_all_bytes(data, pat) {
                let line = extract_line(data, off);
                let bid = boot_id_for(off);
                hits.push((
                    chrono_key(off, write_off, ring_size, wrapped),
                    bid,
                    format!("0x{off:06X} [boot #{bid}]: {line}"),
                ));
            }
        }
        hits.sort_by_key(|&(ck, _, _)| ck);
        hits
    };

    let mut fault_boots = std::collections::BTreeSet::new();

    // 1. PL_LOG_STORE 10-boot stop-write detection
    let kedump_skip_hits = scan_patterns(&[b"kedump: skip due to expdb has data"]);
    let explicit_stop_hits = scan_patterns(&[b"PL_LOG_STORE: stop", b"log_store: stop"]);
    let boot_count_u32 = u32::try_from(boot_starts.len()).ok();
    let write_stopped = !kedump_skip_hits.is_empty()
        || !explicit_stop_hits.is_empty()
        || boot_starts.len() >= PL_LOG_STORE_MAX_BOOTS as usize;

    if write_stopped {
        let mut ev: Vec<String> = kedump_skip_hits
            .iter()
            .chain(explicit_stop_hits.iter())
            .take(4)
            .map(|(_, _, s)| s.clone())
            .collect();
        if ev.is_empty() {
            ev.push(format!(
                "detected {} chronological boot segments (>= {} boot PL_LOG_STORE threshold)",
                boot_starts.len(),
                PL_LOG_STORE_MAX_BOOTS
            ));
        }
        fingerprints.push(FaultFingerprint {
            code: "PL_LOG_STORE_STOPPED".into(),
            severity: FaultSeverity::Warning,
            title: "expdb logging may have stopped (10-boot cap or kedump skip)".into(),
            evidence: ev,
            hint: "Run `fastboot erase expdb` (or complete one normal Android boot) before the next test so new logs are persisted.".into(),
            doc_ref: None,
        });
    }

    // 2. RGU / Watchdog reset detection
    let rgu_candidates = scan_patterns(&[b"parse g_rgu_status:", b"[RGU]", b"rst from wdt"]);
    let rgu_faults: Vec<(usize, usize, String)> = rgu_candidates
        .into_iter()
        .filter(|(_, _, s)| parse_rgu_nonzero(s))
        .collect();
    if !rgu_faults.is_empty() {
        let in_latest = rgu_faults
            .iter()
            .any(|(_, bid, _)| *bid == latest_boot_idx || latest_boot_idx == 0);
        for (_, bid, _) in &rgu_faults {
            fault_boots.insert(*bid);
        }
        fingerprints.push(FaultFingerprint {
            code: "RGU_WDT_RESET".into(),
            severity: if in_latest {
                FaultSeverity::Error
            } else {
                FaultSeverity::Warning
            },
            title: if in_latest {
                "Non-zero RGU / Watchdog reset detected in latest boot".into()
            } else {
                "Non-zero RGU / Watchdog reset detected in older boot segment".into()
            },
            evidence: rgu_faults
                .into_iter()
                .rev()
                .take(4)
                .rev()
                .map(|(_, _, s)| s)
                .collect(),
            hint:
                "Inspect TOPRGU reset status bits and watchdog kick intervals prior to the reset."
                    .into(),
            doc_ref: None,
        });
    }

    // 3. EL2 / EL1 synchronous abort / data fault / register dump
    let abort_hits = scan_patterns(&[
        b"data fault:",
        b"data abort",
        b"prefetch abort",
        b"undefined instruction",
        b"Synchronous Exception",
        b"ESR_EL2",
        b"ESR_EL1",
        b"FAR_EL2",
        b"FAR_EL1",
    ]);
    if !abort_hits.is_empty() {
        let in_latest = abort_hits
            .iter()
            .any(|(_, bid, _)| *bid == latest_boot_idx || latest_boot_idx == 0);
        for (_, bid, _) in &abort_hits {
            fault_boots.insert(*bid);
        }
        fingerprints.push(FaultFingerprint {
            code: "EL2_EL1_ABORT".into(),
            severity: if in_latest {
                FaultSeverity::Fatal
            } else {
                FaultSeverity::Warning
            },
            title: if in_latest {
                "CPU exception / EL2-EL1 abort detected in latest boot".into()
            } else {
                "CPU exception / EL2-EL1 abort detected in older/stale boot segment".into()
            },
            evidence: abort_hits.into_iter().rev().take(5).rev().map(|(_, _, s)| s).collect(),
            hint: "Decode ESR/ELR/FAR addresses against the active bootloader or kernel ELF symbol table.".into(),
            doc_ref: None,
        });
    }

    // 4. Linux Kernel panic / BUG
    let kpanic_hits = scan_patterns(&[
        b"Kernel panic",
        b"Unable to handle kernel",
        b"BUG:",
        b"Internal error:",
    ]);
    if !kpanic_hits.is_empty() {
        let in_latest = kpanic_hits
            .iter()
            .any(|(_, bid, _)| *bid == latest_boot_idx || latest_boot_idx == 0);
        for (_, bid, _) in &kpanic_hits {
            fault_boots.insert(*bid);
        }
        fingerprints.push(FaultFingerprint {
            code: "KERNEL_PANIC".into(),
            severity: if in_latest {
                FaultSeverity::Fatal
            } else {
                FaultSeverity::Warning
            },
            title: if in_latest {
                "Linux kernel panic / BUG detected in latest boot".into()
            } else {
                "Linux kernel panic / BUG detected in older/stale boot segment".into()
            },
            evidence: kpanic_hits.into_iter().rev().take(5).rev().map(|(_, _, s)| s).collect(),
            hint: "Check the kernel log tail around the panic PC/LR and verify DTB / driver initialization.".into(),
            doc_ref: None,
        });
    }

    // 5. Bootloader panic / ASSERT / HALT
    let lk_panic_hits = scan_patterns(&[b"panic (", b"ASSERT FAILED", b"HALT: action"]);
    if !lk_panic_hits.is_empty() {
        let in_latest = lk_panic_hits
            .iter()
            .any(|(_, bid, _)| *bid == latest_boot_idx || latest_boot_idx == 0);
        for (_, bid, _) in &lk_panic_hits {
            fault_boots.insert(*bid);
        }
        fingerprints.push(FaultFingerprint {
            code: "LK_PANIC_ASSERT".into(),
            severity: if in_latest {
                FaultSeverity::Fatal
            } else {
                FaultSeverity::Warning
            },
            title: if in_latest {
                "Bootloader panic / ASSERT / HALT in latest boot".into()
            } else {
                "Bootloader panic / ASSERT / HALT in older/stale boot segment".into()
            },
            evidence: lk_panic_hits
                .into_iter()
                .rev()
                .take(4)
                .rev()
                .map(|(_, _, s)| s)
                .collect(),
            hint: "Review bootloader caller address and recent patch sites before reflashing."
                .into(),
            doc_ref: None,
        });
    }

    // 6. AVB footer / hash verification failure
    let avb_hits = scan_patterns(&[
        b"avb_slot_verify.c",
        b"ERROR: boot",
        b"AVB verification failed",
    ]);
    let avb_errors: Vec<(usize, usize, String)> = avb_hits
        .into_iter()
        .filter(|(_, _, s)| {
            let l = s.to_ascii_lowercase();
            l.contains("error") || l.contains("fail") || l.contains("mismatch")
        })
        .collect();
    if !avb_errors.is_empty() {
        let in_latest = avb_errors
            .iter()
            .any(|(_, bid, _)| *bid == latest_boot_idx || latest_boot_idx == 0);
        for (_, bid, _) in &avb_errors {
            fault_boots.insert(*bid);
        }
        fingerprints.push(FaultFingerprint {
            code: "AVB_VERIFY_ERROR".into(),
            severity: if in_latest {
                FaultSeverity::Error
            } else {
                FaultSeverity::Warning
            },
            title: "AVB footer / hash verification error detected".into(),
            evidence: avb_errors
                .into_iter()
                .rev()
                .take(4)
                .rev()
                .map(|(_, _, s)| s)
                .collect(),
            hint: "Verify AVB footer/vbmeta digest and bootloader unlock state.".into(),
            doc_ref: None,
        });
    }

    // Build boot segments summary
    let boot_segments: Vec<BootSegment> = boot_starts
        .iter()
        .enumerate()
        .map(|(idx, &off)| {
            let boot_num = idx + 1;
            let region = if !wrapped {
                "linear"
            } else if off >= write_off {
                "pre-wrap"
            } else {
                "post-wrap"
            };
            BootSegment {
                index: boot_num,
                offset: off,
                region: region.to_string(),
                is_latest: boot_num == latest_boot_idx,
                has_fault: fault_boots.contains(&boot_num),
                rgu_status: Some(extract_line(data, off)),
            }
        })
        .collect();

    // Extract latest log tail in chronological order
    let latest_log_tail = if wrapped {
        let mut chrono_tail = Vec::new();
        let pre = &data[write_off..];
        let post = &data[..write_off];
        if post.iter().any(|&b| b != 0) {
            chrono_tail = extract_tail_lines(post, 24);
        }
        if chrono_tail.is_empty() {
            chrono_tail = extract_tail_lines(pre, 24);
        }
        chrono_tail
    } else {
        extract_tail_lines(data, 24)
    };

    let healthy = !fingerprints
        .iter()
        .any(|f| matches!(f.severity, FaultSeverity::Error | FaultSeverity::Fatal));

    DiagReport {
        device_serial: None,
        mode: None,
        healthy,
        ring_status: ExpdbRingStatus {
            total_bytes: raw.len(),
            ring_size,
            has_mtk_header,
            write_offset: write_off,
            wrapped,
            uart_flag,
            emmc_index,
            boot_count: boot_count_u32,
            write_stopped,
        },
        boot_segments,
        latest_log_tail,
        key_events,
        fingerprints,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ring_with_header(size: usize, write_head: usize) -> Vec<u8> {
        let mut buf = vec![0u8; size];
        let hdr_off = size - RING_HEADER_SIZE;
        buf[hdr_off..hdr_off + 4].copy_from_slice(&LOG_EMMC_SIG.to_le_bytes());
        buf[hdr_off + 4..hdr_off + 8].copy_from_slice(&(write_head as u32).to_le_bytes());
        buf[hdr_off + 8..hdr_off + 12].copy_from_slice(&1u32.to_le_bytes());
        buf[hdr_off + 12..hdr_off + 16].copy_from_slice(&2u32.to_le_bytes());
        buf
    }

    #[test]
    fn empty_and_all_zero_dump_is_healthy_info() {
        let r0 = analyze_expdb(&[]);
        assert!(r0.healthy);
        assert_eq!(r0.fingerprints[0].code, "EXPDB_EMPTY");

        let r1 = analyze_expdb(&vec![0u8; 8192]);
        assert!(r1.healthy);
        assert_eq!(r1.fingerprints[0].code, "EXPDB_EMPTY");

        let r2 = analyze_expdb(&vec![0xFFu8; 8192]);
        assert!(r2.healthy);
        assert_eq!(r2.fingerprints[0].code, "EXPDB_EMPTY");
    }

    #[test]
    fn normal_clean_ring_reports_healthy() {
        let mut buf = build_ring_with_header(0x10000, 0x2000);
        let log = b"parse g_rgu_status: 0x0\n[AB] ab_suffix: _a\nfastboot: processing\n";
        buf[0x100..0x100 + log.len()].copy_from_slice(log);

        let report = analyze_expdb(&buf);
        assert!(report.healthy);
        assert!(report.ring_status.has_mtk_header);
        assert!(!report.ring_status.wrapped);
        assert_eq!(report.boot_segments.len(), 1);
        assert!(report.boot_segments[0].is_latest);
        assert!(!report.boot_segments[0].has_fault);
        assert!(report.fingerprints.is_empty());
    }

    #[test]
    fn wrapped_ring_orders_pre_wrap_stale_crash_before_latest_clean_boot() {
        let mut buf = build_ring_with_header(0x20000, 0x4000);
        // Newer post-wrap boot @ 0x1000 (clean)
        let newer = b"parse g_rgu_status: 0x0\n[AB] ab_suffix: _a\nfastboot: ready\n";
        buf[0x1000..0x1000 + newer.len()].copy_from_slice(newer);
        // Older pre-wrap boot @ 0x18000 (stale data fault)
        let older =
            b"parse g_rgu_status: 0x2\ndata fault: stale pre-wrap abort ESR_EL2=0x96000004\n";
        buf[0x18000..0x18000 + older.len()].copy_from_slice(older);

        let report = analyze_expdb(&buf);
        assert!(report.ring_status.wrapped);
        assert_eq!(report.boot_segments.len(), 2);
        // Chronological order: boot #1 = pre-wrap @ 0x18000, boot #2 = post-wrap @ 0x1000 (LATEST)
        assert_eq!(report.boot_segments[0].offset, 0x18000);
        assert_eq!(report.boot_segments[0].region, "pre-wrap");
        assert!(report.boot_segments[0].has_fault);
        assert_eq!(report.boot_segments[1].offset, 0x1000);
        assert_eq!(report.boot_segments[1].region, "post-wrap");
        assert!(report.boot_segments[1].is_latest);
        assert!(!report.boot_segments[1].has_fault);
        // Stale fault is downgraded to Warning so latest boot is still healthy!
        assert!(report.healthy);
        assert!(report
            .fingerprints
            .iter()
            .any(|f| f.code == "EL2_EL1_ABORT" && f.severity == FaultSeverity::Warning));
        assert!(report
            .fingerprints
            .iter()
            .any(|f| f.code == "RGU_WDT_RESET" && f.severity == FaultSeverity::Warning));
    }

    #[test]
    fn detects_ten_boot_stop_write_and_kedump_skip() {
        let mut log = String::new();
        for i in 0..10 {
            log.push_str(&format!("parse g_rgu_status: 0x0\nboot #{i}\n"));
        }
        log.push_str("kedump: skip due to expdb has data\n");

        let report = analyze_expdb(log.as_bytes());
        assert!(report.ring_status.write_stopped);
        assert_eq!(report.ring_status.boot_count, Some(10));
        assert!(report
            .fingerprints
            .iter()
            .any(|f| f.code == "PL_LOG_STORE_STOPPED" && f.hint.contains("fastboot erase expdb")));
    }

    #[test]
    fn detects_rgu_wdt_el2_abort_kernel_panic_and_avb_failure() {
        let log = concat!(
            "parse g_rgu_status: 0x2\n",
            "rst from wdt_kick\n",
            "data fault: FAR_EL2=0xdeadbeef ESR_EL2=0x96000004 ELR_EL2=0x40001000\n",
            "Kernel panic - not syncing: VFS: Unable to mount root fs\n",
            "avb_slot_verify.c:457: ERROR: boot_a: Hash of data does not match digest\n",
        );
        let report = analyze_expdb(log.as_bytes());
        assert!(!report.healthy);
        let codes: Vec<&str> = report
            .fingerprints
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        assert!(codes.contains(&"RGU_WDT_RESET"));
        assert!(codes.contains(&"EL2_EL1_ABORT"));
        assert!(codes.contains(&"KERNEL_PANIC"));
        assert!(codes.contains(&"AVB_VERIFY_ERROR"));
    }
}
