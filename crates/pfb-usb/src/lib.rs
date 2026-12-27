//! Cross-platform Fastboot USB transport built on pure-Rust `nusb 0.2`.
//!
//! Handles USB interface matching (`0xFF / 0x42 / 0x03`), single-device
//! auto-selection, and Windows WinUSB consecutive-process handle-race
//! mitigation via linear-backoff reopen with a read-only `getvar:version`
//! pipeline liveness probe.

use std::collections::VecDeque;
use std::thread;
use std::time::Duration;

use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, Direction, In, Out, TransferError};
use nusb::{Device, DeviceInfo, Endpoint, Interface, MaybeFuture};
use pfb_proto::{
    FastbootClient, ProtoError, Transport, FASTBOOT_USB_CLASS, FASTBOOT_USB_PROTOCOL,
    FASTBOOT_USB_SUBCLASS,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default linear-backoff delays used when reopening a device after a transient
/// WinUSB handle race or stale pipe error.
pub const DEFAULT_RETRY_BACKOFFS_MS: &[u64] = &[80, 160, 240];

/// Default timeout for the read-only `getvar:version` pipeline liveness probe.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);

/// Maximum size of a single USB bulk transfer chunk.
const MAX_BULK_TRANSFER_BYTES: usize = 64 * 1024;

/// Errors returned by USB discovery and transport management.
#[derive(Debug, Error)]
pub enum UsbError {
    /// No Fastboot-capable USB device was found.
    #[error("no Fastboot USB device found")]
    NoDeviceFound,

    /// Requested serial number did not match any connected Fastboot device.
    #[error("Fastboot device with serial `{0}` not found")]
    SerialNotFound(String),

    /// Multiple Fastboot devices are connected and no serial was specified.
    #[error("multiple Fastboot devices connected ({}); pass -s/--serial", .0.join(", "))]
    MultipleDevices(Vec<String>),

    /// USB enumeration failed.
    #[error("failed to enumerate USB devices: {0}")]
    Enumeration(String),

    /// Opening the USB device or claiming the Fastboot interface failed.
    #[error("failed to open USB device `{serial}`: {reason}")]
    OpenFailed { serial: String, reason: String },

    /// Required Bulk IN/OUT endpoints were missing from the Fastboot interface.
    #[error("Fastboot interface {interface} missing required Bulk IN/OUT endpoints")]
    MissingEndpoints { interface: u8 },

    /// Pipeline liveness probe (`getvar:version`) failed across all retries.
    #[error("USB pipeline liveness probe failed after {attempts} attempts: {reason}")]
    ProbeFailed { attempts: usize, reason: String },
}

/// Metadata describing an attached Fastboot-capable USB device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceInfo {
    pub serial: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub bus_id: String,
    pub device_address: u8,
    pub interface_number: u8,
}

/// Options controlling how [`UsbTransport::open`] selects and probes a device.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Optional target device serial number (`-s/--serial`).
    pub serial: Option<String>,
    /// Whether to run a read-only `getvar:version` liveness probe after open.
    pub probe_liveness: bool,
    /// Timeout for each liveness probe attempt.
    pub probe_timeout: Duration,
    /// Linear backoff delays between reopen attempts.
    pub retry_backoffs: Vec<Duration>,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            serial: None,
            probe_liveness: true,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            retry_backoffs: DEFAULT_RETRY_BACKOFFS_MS
                .iter()
                .copied()
                .map(Duration::from_millis)
                .collect(),
        }
    }
}

/// Check whether a USB interface triple matches the Android Fastboot specification.
pub const fn is_fastboot_interface(class: u8, subclass: u8, protocol: u8) -> bool {
    class == FASTBOOT_USB_CLASS
        && subclass == FASTBOOT_USB_SUBCLASS
        && protocol == FASTBOOT_USB_PROTOCOL
}

fn find_fastboot_interface_number(dev: &DeviceInfo) -> Option<u8> {
    if let Some(intf) = dev
        .interfaces()
        .find(|i| is_fastboot_interface(i.class(), i.subclass(), i.protocol()))
    {
        return Some(intf.interface_number());
    }
    if is_fastboot_interface(dev.class(), dev.subclass(), dev.protocol()) {
        return Some(0);
    }
    None
}

fn to_device_info(dev: &DeviceInfo, interface_number: u8) -> UsbDeviceInfo {
    let serial = dev
        .serial_number()
        .map(ToString::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{:04x}:{:04x}@{}:{}",
                dev.vendor_id(),
                dev.product_id(),
                dev.bus_id(),
                dev.device_address()
            )
        });

    UsbDeviceInfo {
        serial,
        vendor_id: dev.vendor_id(),
        product_id: dev.product_id(),
        manufacturer: dev.manufacturer_string().map(ToString::to_string),
        product: dev.product_string().map(ToString::to_string),
        bus_id: dev.bus_id().to_string(),
        device_address: dev.device_address(),
        interface_number,
    }
}

/// Enumerate all connected USB devices exposing a Fastboot interface (`0xFF/0x42/0x03`).
pub fn list_devices() -> Result<Vec<UsbDeviceInfo>, UsbError> {
    let iter = nusb::list_devices()
        .wait()
        .map_err(|e| UsbError::Enumeration(e.to_string()))?;

    let mut devices = Vec::new();
    for dev in iter {
        if let Some(iface) = find_fastboot_interface_number(&dev) {
            devices.push(to_device_info(&dev, iface));
        }
    }
    devices.sort_by(|a, b| a.serial.cmp(&b.serial));
    Ok(devices)
}

/// Select a single Fastboot device given an optional serial number.
///
/// Exposed as a pure helper so selection rules can be unit-tested without hardware.
pub fn select_from_list<'a>(
    devices: &'a [UsbDeviceInfo],
    serial: Option<&str>,
) -> Result<&'a UsbDeviceInfo, UsbError> {
    match serial {
        Some(target) => devices
            .iter()
            .find(|d| d.serial == target)
            .ok_or_else(|| UsbError::SerialNotFound(target.to_string())),
        None => match devices.len() {
            0 => Err(UsbError::NoDeviceFound),
            1 => Ok(&devices[0]),
            _ => Err(UsbError::MultipleDevices(
                devices.iter().map(|d| d.serial.clone()).collect(),
            )),
        },
    }
}

fn find_matching_raw_device(serial: Option<&str>) -> Result<(DeviceInfo, UsbDeviceInfo), UsbError> {
    let iter = nusb::list_devices()
        .wait()
        .map_err(|e| UsbError::Enumeration(e.to_string()))?;

    let mut candidates: Vec<(DeviceInfo, UsbDeviceInfo)> = Vec::new();
    for dev in iter {
        if let Some(iface) = find_fastboot_interface_number(&dev) {
            let info = to_device_info(&dev, iface);
            candidates.push((dev, info));
        }
    }
    candidates.sort_by(|a, b| a.1.serial.cmp(&b.1.serial));

    let infos: Vec<UsbDeviceInfo> = candidates.iter().map(|(_, info)| info.clone()).collect();
    let chosen_serial = select_from_list(&infos, serial)?.serial.clone();

    candidates
        .into_iter()
        .find(|(_, info)| info.serial == chosen_serial)
        .ok_or(UsbError::NoDeviceFound)
}

/// Active USB Bulk IN/OUT transport implementing [`pfb_proto::Transport`].
pub struct UsbTransport {
    info: UsbDeviceInfo,
    _device: Device,
    _interface: Interface,
    ep_in: Endpoint<Bulk, In>,
    ep_out: Endpoint<Bulk, Out>,
    read_stash: VecDeque<u8>,
}

impl UsbTransport {
    /// Open a Fastboot USB device using the provided [`OpenOptions`].
    ///
    /// Performs finite linear-backoff retries if opening, claiming, or the
    /// read-only `getvar:version` liveness probe hits a transient handle race.
    pub fn open(opts: &OpenOptions) -> Result<Self, UsbError> {
        let total_attempts = opts.retry_backoffs.len() + 1;
        let mut last_err: Option<UsbError> = None;

        for attempt in 0..total_attempts {
            let (raw_dev, dev_info) = match find_matching_raw_device(opts.serial.as_deref()) {
                Ok(pair) => pair,
                Err(UsbError::MultipleDevices(list)) => {
                    return Err(UsbError::MultipleDevices(list))
                }
                Err(e) if attempt == 0 => return Err(e),
                Err(e) => {
                    last_err = Some(e);
                    if let Some(delay) = opts.retry_backoffs.get(attempt) {
                        thread::sleep(*delay);
                    }
                    continue;
                }
            };

            match Self::open_once(&raw_dev, dev_info, opts.probe_liveness, opts.probe_timeout) {
                Ok(transport) => return Ok(transport),
                Err(UsbError::ProbeFailed { reason, .. }) => {
                    last_err = Some(UsbError::ProbeFailed {
                        attempts: attempt + 1,
                        reason,
                    });
                    if let Some(delay) = opts.retry_backoffs.get(attempt) {
                        thread::sleep(*delay);
                    }
                }
                Err(err) => {
                    last_err = Some(err);
                    if let Some(delay) = opts.retry_backoffs.get(attempt) {
                        thread::sleep(*delay);
                    }
                }
            }
        }

        Err(last_err.unwrap_or(UsbError::NoDeviceFound))
    }

    fn open_once(
        raw_dev: &DeviceInfo,
        info: UsbDeviceInfo,
        probe_liveness: bool,
        probe_timeout: Duration,
    ) -> Result<Self, UsbError> {
        let device = raw_dev.open().wait().map_err(|e| UsbError::OpenFailed {
            serial: info.serial.clone(),
            reason: e.to_string(),
        })?;

        let interface = device
            .detach_and_claim_interface(info.interface_number)
            .wait()
            .map_err(|e| UsbError::OpenFailed {
                serial: info.serial.clone(),
                reason: format!("claim interface {}: {e}", info.interface_number),
            })?;

        let (ep_in_addr, ep_out_addr) = locate_bulk_endpoints(&interface, info.interface_number)?;

        let ep_in =
            interface
                .endpoint::<Bulk, In>(ep_in_addr)
                .map_err(|e| UsbError::OpenFailed {
                    serial: info.serial.clone(),
                    reason: format!("open bulk IN 0x{ep_in_addr:02x}: {e}"),
                })?;
        let ep_out =
            interface
                .endpoint::<Bulk, Out>(ep_out_addr)
                .map_err(|e| UsbError::OpenFailed {
                    serial: info.serial.clone(),
                    reason: format!("open bulk OUT 0x{ep_out_addr:02x}: {e}"),
                })?;

        let mut transport = Self {
            info,
            _device: device,
            _interface: interface,
            ep_in,
            ep_out,
            read_stash: VecDeque::new(),
        };

        if probe_liveness {
            probe_pipeline(&mut transport, probe_timeout)?;
        }

        Ok(transport)
    }

    /// Return metadata for the opened USB device.
    pub fn info(&self) -> &UsbDeviceInfo {
        &self.info
    }
}

fn locate_bulk_endpoints(interface: &Interface, iface_num: u8) -> Result<(u8, u8), UsbError> {
    let mut ep_in = None;
    let mut ep_out = None;

    if let Some(desc) = interface.descriptor() {
        for ep in desc.endpoints() {
            if ep.transfer_type() != TransferType::Bulk {
                continue;
            }
            match ep.direction() {
                Direction::In if ep_in.is_none() => ep_in = Some(ep.address()),
                Direction::Out if ep_out.is_none() => ep_out = Some(ep.address()),
                _ => {}
            }
        }
    }

    match (ep_in, ep_out) {
        (Some(i), Some(o)) => Ok((i, o)),
        _ => Err(UsbError::MissingEndpoints {
            interface: iface_num,
        }),
    }
}

fn probe_pipeline(transport: &mut UsbTransport, timeout: Duration) -> Result<(), UsbError> {
    let mut client = FastbootClient::new(transport).with_cmd_timeout(timeout);
    match client.send_command("getvar:version") {
        // Both OKAY and RemoteFail prove the USB bulk IN/OUT pipe is responsive.
        Ok(_) | Err(ProtoError::RemoteFail { .. }) => Ok(()),
        Err(e) => Err(UsbError::ProbeFailed {
            attempts: 1,
            reason: e.to_string(),
        }),
    }
}

fn map_transfer_error(err: TransferError) -> ProtoError {
    match err {
        TransferError::Cancelled => ProtoError::Timeout,
        TransferError::Disconnected => ProtoError::Disconnected(err.to_string()),
        other => ProtoError::Io(other.to_string()),
    }
}

impl Transport for UsbTransport {
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<usize, ProtoError> {
        if data.is_empty() {
            return Ok(0);
        }
        let chunk_len = data.len().min(MAX_BULK_TRANSFER_BYTES);
        let buf: Buffer = data[..chunk_len].to_vec().into();
        let completion = self.ep_out.transfer_blocking(buf, timeout);
        match completion.status {
            Ok(()) => Ok(completion.actual_len),
            Err(err) => Err(map_transfer_error(err)),
        }
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, ProtoError> {
        if buf.is_empty() {
            return Ok(0);
        }

        if !self.read_stash.is_empty() {
            let take = buf.len().min(self.read_stash.len());
            for slot in buf.iter_mut().take(take) {
                *slot = self.read_stash.pop_front().unwrap_or(0);
            }
            return Ok(take);
        }

        let mps = self.ep_in.max_packet_size().max(64);
        // nusb requires IN transfer requested_len to be a nonzero multiple of max_packet_size.
        let req_len = if buf.len() >= mps {
            ((buf.len().min(MAX_BULK_TRANSFER_BYTES)) / mps) * mps
        } else {
            mps
        };

        let completion = self.ep_in.transfer_blocking(Buffer::new(req_len), timeout);
        match completion.status {
            Ok(()) => {
                let received = &completion.buffer[..completion.actual_len];
                let copy_len = received.len().min(buf.len());
                buf[..copy_len].copy_from_slice(&received[..copy_len]);
                if received.len() > copy_len {
                    self.read_stash.extend(&received[copy_len..]);
                }
                Ok(copy_len)
            }
            Err(err) => Err(map_transfer_error(err)),
        }
    }

    fn max_packet_size(&self) -> usize {
        self.ep_out.max_packet_size().max(64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_device(serial: &str) -> UsbDeviceInfo {
        UsbDeviceInfo {
            serial: serial.to_string(),
            vendor_id: 0x18d1,
            product_id: 0xd00d,
            manufacturer: Some("Generic".into()),
            product: Some("Fastboot".into()),
            bus_id: "1".into(),
            device_address: 2,
            interface_number: 0,
        }
    }

    #[test]
    fn fastboot_interface_matching() {
        assert!(is_fastboot_interface(0xFF, 0x42, 0x03));
        assert!(!is_fastboot_interface(0xFF, 0x42, 0x01)); // ADB
        assert!(!is_fastboot_interface(0x08, 0x06, 0x50)); // Mass storage
    }

    #[test]
    fn device_selection_rules() {
        let empty: Vec<UsbDeviceInfo> = vec![];
        assert!(matches!(
            select_from_list(&empty, None),
            Err(UsbError::NoDeviceFound)
        ));

        let single = vec![fake_device("TESTSERIAL00001")];
        assert_eq!(
            select_from_list(&single, None).unwrap().serial,
            "TESTSERIAL00001"
        );
        assert_eq!(
            select_from_list(&single, Some("TESTSERIAL00001"))
                .unwrap()
                .serial,
            "TESTSERIAL00001"
        );
        assert!(matches!(
            select_from_list(&single, Some("TESTSERIAL99999")),
            Err(UsbError::SerialNotFound(_))
        ));

        let multi = vec![
            fake_device("TESTSERIAL00001"),
            fake_device("TESTSERIAL00002"),
        ];
        assert!(matches!(
            select_from_list(&multi, None),
            Err(UsbError::MultipleDevices(ref s)) if s.len() == 2
        ));
        assert_eq!(
            select_from_list(&multi, Some("TESTSERIAL00002"))
                .unwrap()
                .serial,
            "TESTSERIAL00002"
        );
    }

    #[test]
    fn default_open_options_have_linear_backoff() {
        let opts = OpenOptions::default();
        assert!(opts.probe_liveness);
        assert_eq!(
            opts.retry_backoffs,
            vec![
                Duration::from_millis(80),
                Duration::from_millis(160),
                Duration::from_millis(240),
            ]
        );
    }
}
