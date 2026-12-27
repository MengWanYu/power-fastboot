use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Strongly-typed operating mode of a connected or absent device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceMode {
    /// Standard bootloader Fastboot (e.g. LK / ABL / U-Boot / UEFI).
    NormalLk,
    /// Custom bootloader exposing custom handshake/marker variables.
    CustomBootloader,
    /// MediaTek AEE / MRDUMP crash-recovery Fastboot mode.
    AeeFastboot,
    /// Userspace Fastboot (`fastbootd`, `is-userspace = yes`).
    Fastbootd,
    /// Android Debug Bridge mode (reserved for multi-mode workflows).
    Adb,
    /// No device currently reachable.
    Disconnected,
}

impl std::fmt::Display for DeviceMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::NormalLk => "normal_lk",
            Self::CustomBootloader => "custom_bootloader",
            Self::AeeFastboot => "aee_fastboot",
            Self::Fastbootd => "fastbootd",
            Self::Adb => "adb",
            Self::Disconnected => "disconnected",
        };
        f.write_str(label)
    }
}

/// Structured status snapshot derived from Fastboot variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub mode: DeviceMode,
    pub serial: Option<String>,
    pub product: Option<String>,
    pub current_slot: Option<String>,
    pub max_download_size: Option<u64>,
    pub max_download_size_raw: Option<String>,
    pub is_userspace: Option<bool>,
    pub version: Option<String>,
    pub version_bootloader: Option<String>,
    pub unlocked: Option<bool>,
    pub secure: Option<bool>,
}

/// Classify a device's [`DeviceMode`] from its `getvar` map.
///
/// Optional `custom_bootloader_markers` allow callers or policies to match
/// custom bootloader strings in `version-bootloader` without hardcoding vendor
/// or device names in the core protocol crate.
pub fn classify_device_mode(
    vars: &BTreeMap<String, String>,
    custom_bootloader_markers: &[&str],
) -> DeviceMode {
    if parse_bool_var(vars.get("is-userspace")) == Some(true) {
        return DeviceMode::Fastbootd;
    }

    let version_bl_lower = vars
        .get("version-bootloader")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let has_aee_var = vars.keys().any(|k| {
        let kl = k.to_ascii_lowercase();
        kl.starts_with("aee-") || kl.starts_with("mrdump")
    });
    let boot_mode_aee = vars
        .get("boot-mode")
        .map(|v| {
            let vl = v.to_ascii_lowercase();
            vl.contains("aee") || vl.contains("mrdump")
        })
        .unwrap_or(false);
    if has_aee_var
        || boot_mode_aee
        || version_bl_lower.contains("aee")
        || version_bl_lower.contains("mrdump")
    {
        return DeviceMode::AeeFastboot;
    }

    let has_custom_var =
        vars.contains_key("custom-bootloader") || vars.contains_key("power-fastboot-ext");
    let matches_custom_marker = custom_bootloader_markers
        .iter()
        .any(|m| !m.is_empty() && version_bl_lower.contains(&m.to_ascii_lowercase()));
    if has_custom_var || matches_custom_marker {
        return DeviceMode::CustomBootloader;
    }

    DeviceMode::NormalLk
}

/// Build a [`DeviceStatus`] from collected Fastboot variables and an optional
/// USB-descriptor fallback serial number.
pub fn build_device_status(
    vars: &BTreeMap<String, String>,
    usb_serial: Option<&str>,
    custom_bootloader_markers: &[&str],
) -> DeviceStatus {
    let mode = classify_device_mode(vars, custom_bootloader_markers);
    let serial = vars
        .get("serialno")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| usb_serial.map(ToString::to_string));
    let max_download_size_raw = vars.get("max-download-size").cloned();
    let max_download_size = max_download_size_raw
        .as_deref()
        .and_then(parse_fastboot_size);

    DeviceStatus {
        mode,
        serial,
        product: vars.get("product").cloned(),
        current_slot: vars.get("current-slot").cloned(),
        max_download_size,
        max_download_size_raw,
        is_userspace: parse_bool_var(vars.get("is-userspace")),
        version: vars.get("version").cloned(),
        version_bootloader: vars.get("version-bootloader").cloned(),
        unlocked: parse_bool_var(vars.get("unlocked")),
        secure: parse_bool_var(vars.get("secure")),
    }
}

/// Parse common Fastboot boolean values (`yes`/`no`, `true`/`false`, `1`/`0`).
pub fn parse_bool_var(val: Option<&String>) -> Option<bool> {
    let s = val?.trim().to_ascii_lowercase();
    match s.as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

/// Parse a Fastboot size value (hex with optional `0x` prefix, or decimal).
pub fn parse_fastboot_size(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if let Ok(dec) = trimmed.parse::<u64>() {
        Some(dec)
    } else {
        u64::from_str_radix(trimmed, 16).ok()
    }
}
