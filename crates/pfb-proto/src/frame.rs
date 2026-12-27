use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ProtoError;

/// A single decoded Fastboot wire response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseFrame {
    /// Command succeeded (`OKAY<msg>`).
    Okay(String),
    /// Command failed (`FAIL<msg>`).
    Fail(String),
    /// Informational diagnostic line (`INFO<msg>`).
    Info(String),
    /// Multi-line text line (`TEXT<msg>`).
    Text(String),
    /// Data phase ready (`DATA<hex8>`).
    Data(u32),
}

/// Aggregated response from a completed Fastboot command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResponse {
    /// Payload following `OKAY`.
    pub message: String,
    /// `INFO` frames received before `OKAY`.
    pub info: Vec<String>,
    /// `TEXT` frames received before `OKAY`.
    pub text: Vec<String>,
}

/// Parse a raw Fastboot response packet into a [`ResponseFrame`].
pub fn parse_frame(raw: &[u8]) -> Result<ResponseFrame, ProtoError> {
    if raw.len() < 4 {
        return Err(ProtoError::Protocol(format!(
            "response frame too short ({} bytes)",
            raw.len()
        )));
    }

    let prefix = &raw[..4];
    let payload_bytes = trim_trailing_nuls(&raw[4..]);
    let payload = String::from_utf8_lossy(payload_bytes).into_owned();

    match prefix {
        b"OKAY" => Ok(ResponseFrame::Okay(payload)),
        b"FAIL" => Ok(ResponseFrame::Fail(payload)),
        b"INFO" => Ok(ResponseFrame::Info(payload)),
        b"TEXT" => Ok(ResponseFrame::Text(payload)),
        b"DATA" => {
            let trimmed = payload.trim();
            if trimmed.len() != 8 {
                return Err(ProtoError::Protocol(format!(
                    "DATA frame must carry 8 hex digits, got `{trimmed}`"
                )));
            }
            let len = u32::from_str_radix(trimmed, 16).map_err(|e| {
                ProtoError::Protocol(format!("invalid DATA length `{trimmed}`: {e}"))
            })?;
            Ok(ResponseFrame::Data(len))
        }
        other => Err(ProtoError::Protocol(format!(
            "unknown response prefix `{}`",
            String::from_utf8_lossy(other)
        ))),
    }
}

fn trim_trailing_nuls(mut bytes: &[u8]) -> &[u8] {
    while let Some(&0) = bytes.last() {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Parse `INFO` lines returned by `getvar:all` into a sorted key-value map.
///
/// Bootloaders commonly emit lines with leading tabs/spaces and colon-qualified
/// keys such as `\tpartition-size:lk_a: 1000000` or `is-userspace: no`.
/// Splitting on the first `": "` preserves colons inside composite variable
/// names, falling back to `rsplit_once(':')` when no space follows the colon.
pub fn parse_getvar_all_lines(info_lines: &[String]) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for line in info_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let split = trimmed
            .split_once(": ")
            .or_else(|| trimmed.rsplit_once(':'));
        if let Some((k, v)) = split {
            let key = k.trim();
            if !key.is_empty() {
                vars.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    vars
}
