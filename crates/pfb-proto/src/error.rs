use thiserror::Error;

/// Errors produced by the Fastboot wire protocol layer.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// Transport timed out while waiting for I/O.
    #[error("transport timeout")]
    Timeout,

    /// Transport disconnected before or during an operation.
    #[error("device disconnected: {0}")]
    Disconnected(String),

    /// Generic transport I/O failure.
    #[error("transport I/O error: {0}")]
    Io(String),

    /// Malformed or unexpected Fastboot wire frame.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// The device explicitly rejected the command with `FAIL`.
    #[error("device failed command `{command}`: {message}")]
    RemoteFail {
        command: String,
        message: String,
        info: Vec<String>,
    },

    /// Android Sparse image detected during M1 raw flash path.
    #[error(
        "Android Sparse image detected (magic 0x{magic:08X}); native sparse splitting is planned for M3 — provide a raw image or wait for M3 sparse support"
    )]
    SparseImageUnsupported { magic: u32 },

    /// Invalid caller argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Payload length mismatch between expected and actual bytes.
    #[error("size mismatch: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch { expected: u64, actual: u64 },
}
