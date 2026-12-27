use serde::Serialize;
use thiserror::Error;

/// Standardized process exit codes for automation and AI agents.
pub mod exit_code {
    /// Command succeeded.
    pub const OK: i32 = 0;
    /// General protocol, USB, I/O, or argument error.
    pub const GENERAL_ERROR: i32 = 1;
    /// Blocked by an active safety policy before execution.
    #[cfg(feature = "guard")]
    pub const POLICY_BLOCKED: i32 = 2;
    /// Device came online on a different A/B slot than expected.
    pub const SLOT_FALLBACK: i32 = 3;
    /// Timed out waiting for a device.
    pub const WAIT_TIMEOUT: i32 = 4;
}

/// Top-level application error carrying a stable error code and exit code.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("USB error: {0}")]
    Usb(#[from] pfb_usb::UsbError),

    #[error("Fastboot protocol error: {0}")]
    Proto(#[from] pfb_proto::ProtoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[cfg(feature = "guard")]
    #[error("policy error: {0}")]
    PolicyConfig(String),

    #[cfg(feature = "guard")]
    #[error("blocked by safety policy [{rule}]: {reason}")]
    PolicyBlocked { rule: String, reason: String },

    #[error("wait timed out after {timeout_secs}s without finding a Fastboot device")]
    WaitTimeout { timeout_secs: u64 },
}

impl AppError {
    pub fn exit_code(&self) -> i32 {
        match self {
            #[cfg(feature = "guard")]
            Self::PolicyBlocked { .. } => exit_code::POLICY_BLOCKED,
            Self::WaitTimeout { .. } => exit_code::WAIT_TIMEOUT,
            _ => exit_code::GENERAL_ERROR,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Usb(pfb_usb::UsbError::NoDeviceFound) => "NO_DEVICE",
            Self::Usb(pfb_usb::UsbError::SerialNotFound(_)) => "SERIAL_NOT_FOUND",
            Self::Usb(pfb_usb::UsbError::MultipleDevices(_)) => "MULTIPLE_DEVICES",
            Self::Usb(_) => "USB_ERROR",
            Self::Proto(pfb_proto::ProtoError::RemoteFail { .. }) => "REMOTE_FAIL",
            Self::Proto(pfb_proto::ProtoError::SparseImageUnsupported { .. }) => {
                "SPARSE_UNSUPPORTED"
            }
            Self::Proto(pfb_proto::ProtoError::Timeout) => "PROTOCOL_TIMEOUT",
            Self::Proto(pfb_proto::ProtoError::Disconnected(_)) => "DEVICE_DISCONNECTED",
            Self::Proto(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::InvalidArgument(_) => "INVALID_ARGUMENT",
            #[cfg(feature = "guard")]
            Self::PolicyConfig(_) => "POLICY_CONFIG_ERROR",
            #[cfg(feature = "guard")]
            Self::PolicyBlocked { .. } => "POLICY_BLOCKED",
            Self::WaitTimeout { .. } => "WAIT_TIMEOUT",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct JsonSuccess<T: Serialize> {
    pub ok: bool,
    pub command: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub data: T,
}

#[derive(Debug, Serialize)]
pub struct JsonError {
    pub ok: bool,
    pub command: &'static str,
    pub error_code: &'static str,
    pub message: String,
}

pub fn print_json_ok<T: Serialize>(command: &'static str, warnings: Vec<String>, data: T) {
    let envelope = JsonSuccess {
        ok: true,
        command,
        warnings,
        data,
    };
    if let Ok(s) = serde_json::to_string_pretty(&envelope) {
        println!("{s}");
    }
}

pub fn print_json_err(command: &'static str, err: &AppError) {
    let envelope = JsonError {
        ok: false,
        command,
        error_code: err.error_code(),
        message: err.to_string(),
    };
    if let Ok(s) = serde_json::to_string_pretty(&envelope) {
        println!("{s}");
    }
}
