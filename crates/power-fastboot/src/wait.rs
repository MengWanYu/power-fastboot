use std::thread;
use std::time::{Duration, Instant};

use pfb_proto::{DeviceStatus, FastbootClient};
use pfb_usb::{OpenOptions, UsbTransport};
use serde::Serialize;

use crate::output::AppError;

/// Structured outcome of a `wait` command.
#[derive(Debug, Clone, Serialize)]
pub struct WaitOutcome {
    pub event: &'static str,
    pub slot_fallback: bool,
    pub expected_slot: Option<String>,
    pub actual_slot: Option<String>,
    pub elapsed_ms: u64,
    pub status: DeviceStatus,
}

/// Evaluate slot-fallback state from a live [`DeviceStatus`] and optional `--expect-slot`.
pub fn evaluate_wait_outcome(
    status: DeviceStatus,
    expect_slot: Option<&str>,
    elapsed: Duration,
) -> WaitOutcome {
    let expected_slot = expect_slot.map(|s| s.trim().to_ascii_lowercase());
    let actual_slot = status.current_slot.clone();

    let slot_fallback = match (&expected_slot, &actual_slot) {
        (Some(exp), Some(act)) => !act.trim().eq_ignore_ascii_case(exp),
        (Some(_), None) => true,
        (None, _) => false,
    };

    let event = if slot_fallback {
        "SLOT_FALLBACK"
    } else {
        "DEVICE_ONLINE"
    };

    WaitOutcome {
        event,
        slot_fallback,
        expected_slot,
        actual_slot,
        elapsed_ms: elapsed.as_millis() as u64,
        status,
    }
}

/// Passively poll USB enumeration until a matching Fastboot interface appears,
/// then perform a single brief read-only `status` probe and release the handle.
///
/// While waiting, this function NEVER opens or claims any USB handle, allowing
/// other tools or rebooting kernels to use the device without contention.
pub fn wait_for_device(
    serial: Option<&str>,
    timeout_secs: u64,
    poll_ms: u64,
    expect_slot: Option<&str>,
    custom_markers: &[&str],
) -> Result<WaitOutcome, AppError> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(timeout_secs);
    let poll_interval = Duration::from_millis(poll_ms.max(50));

    loop {
        // Passive OS-level USB enumeration only (zero handle open while absent).
        if let Ok(devices) = pfb_usb::list_devices() {
            if let Ok(selected) = pfb_usb::select_from_list(&devices, serial) {
                // Single brief read-only probe; drop transport immediately afterward.
                let open_opts = OpenOptions {
                    serial: Some(selected.serial.clone()),
                    probe_liveness: true,
                    probe_timeout: Duration::from_millis(800),
                    retry_backoffs: Vec::new(),
                };
                if let Ok(transport) = UsbTransport::open(&open_opts) {
                    let usb_serial = transport.info().serial.clone();
                    let mut client =
                        FastbootClient::new(transport).with_cmd_timeout(Duration::from_secs(3));
                    let status_res = client.status(Some(&usb_serial), custom_markers);
                    drop(client);
                    if let Ok(status) = status_res {
                        return Ok(evaluate_wait_outcome(status, expect_slot, start.elapsed()));
                    }
                }
            }
        }

        if Instant::now() >= deadline {
            return Err(AppError::WaitTimeout { timeout_secs });
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(poll_interval.min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use pfb_proto::DeviceMode;

    use super::*;

    fn sample_status(slot: Option<&str>) -> DeviceStatus {
        DeviceStatus {
            mode: DeviceMode::NormalLk,
            serial: Some("TESTSERIAL00001".into()),
            product: Some("generic_arm64".into()),
            current_slot: slot.map(ToString::to_string),
            max_download_size: Some(0x800_0000),
            max_download_size_raw: Some("0x8000000".into()),
            is_userspace: Some(false),
            version: Some("1.9".into()),
            version_bootloader: Some("generic_lk_20260101".into()),
            unlocked: Some(true),
            secure: Some(false),
        }
    }

    #[test]
    fn detects_slot_fallback_on_mismatch() {
        let ok = evaluate_wait_outcome(
            sample_status(Some("a")),
            Some("a"),
            Duration::from_millis(42),
        );
        assert!(!ok.slot_fallback);
        assert_eq!(ok.event, "DEVICE_ONLINE");

        let fallback = evaluate_wait_outcome(
            sample_status(Some("a")),
            Some("b"),
            Duration::from_millis(55),
        );
        assert!(fallback.slot_fallback);
        assert_eq!(fallback.event, "SLOT_FALLBACK");
        assert_eq!(fallback.expected_slot.as_deref(), Some("b"));
        assert_eq!(fallback.actual_slot.as_deref(), Some("a"));

        let no_expect =
            evaluate_wait_outcome(sample_status(Some("a")), None, Duration::from_millis(10));
        assert!(!no_expect.slot_fallback);
        assert_eq!(no_expect.event, "DEVICE_ONLINE");
    }
}
