use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::device_mode::{build_device_status, DeviceStatus};
use crate::frame::{parse_frame, parse_getvar_all_lines, CommandResponse, ResponseFrame};
use crate::{ProtoError, ANDROID_SPARSE_MAGIC};

/// Default timeout for standard Fastboot control commands.
pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for bulk payload transfers and flashing operations.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Default timeout waiting for a reboot acknowledgment before treating
/// disconnect/timeout as a successful reboot.
pub const DEFAULT_REBOOT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum size of a single Fastboot response frame buffer.
pub const RESPONSE_BUF_SIZE: usize = 256;

/// Chunk size used when streaming image payloads to the transport.
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Synchronous byte-oriented transport backing a Fastboot session.
pub trait Transport {
    /// Write up to `data.len()` bytes to the device.
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<usize, ProtoError>;

    /// Read a single Fastboot packet or bulk chunk into `buf`.
    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, ProtoError>;

    /// Write all bytes in `data` to the device.
    fn write_all(&mut self, mut data: &[u8], timeout: Duration) -> Result<(), ProtoError> {
        while !data.is_empty() {
            let written = self.write(data, timeout)?;
            if written == 0 {
                return Err(ProtoError::Io("transport wrote 0 bytes".into()));
            }
            data = &data[written..];
        }
        Ok(())
    }

    /// Maximum packet size reported by the underlying endpoint.
    fn max_packet_size(&self) -> usize {
        512
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<usize, ProtoError> {
        (**self).write(data, timeout)
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, ProtoError> {
        (**self).read(buf, timeout)
    }

    fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<(), ProtoError> {
        (**self).write_all(data, timeout)
    }

    fn max_packet_size(&self) -> usize {
        (**self).max_packet_size()
    }
}

/// Supported Fastboot reboot targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RebootKind {
    /// Standard reboot to OS (`reboot`).
    System,
    /// Reboot into bootloader (`reboot-bootloader`).
    Bootloader,
    /// Reboot into userspace fastbootd (`reboot-fastboot`).
    Fastboot,
    /// Reboot into recovery (`reboot-recovery`).
    Recovery,
}

impl RebootKind {
    /// Exact Fastboot wire command for this reboot target.
    pub const fn wire_command(self) -> &'static str {
        match self {
            Self::System => "reboot",
            Self::Bootloader => "reboot-bootloader",
            Self::Fastboot => "reboot-fastboot",
            Self::Recovery => "reboot-recovery",
        }
    }
}

/// Outcome of a Fastboot reboot command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebootResult {
    pub command: String,
    /// True if the device replied with `OKAY`.
    pub acknowledged: bool,
    /// True if the device disconnected or timed out after receiving the command.
    pub disconnected_after_send: bool,
    pub message: String,
    pub info: Vec<String>,
}

/// Check whether the leading bytes match the Android Sparse image magic (`0xED26FF3A` LE).
pub fn is_android_sparse(header: &[u8]) -> bool {
    header.len() >= 4
        && u32::from_le_bytes([header[0], header[1], header[2], header[3]]) == ANDROID_SPARSE_MAGIC
}

/// High-level Fastboot protocol client parameterized over a [`Transport`].
pub struct FastbootClient<T: Transport> {
    transport: T,
    cmd_timeout: Duration,
    io_timeout: Duration,
    reboot_timeout: Duration,
}

impl<T: Transport> FastbootClient<T> {
    /// Create a new [`FastbootClient`] with default timeouts.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            cmd_timeout: DEFAULT_CMD_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            reboot_timeout: DEFAULT_REBOOT_TIMEOUT,
        }
    }

    /// Override the default command timeout.
    pub fn with_cmd_timeout(mut self, timeout: Duration) -> Self {
        self.cmd_timeout = timeout;
        self
    }

    /// Override the default bulk I/O timeout.
    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Override the reboot read timeout.
    pub fn with_reboot_timeout(mut self, timeout: Duration) -> Self {
        self.reboot_timeout = timeout;
        self
    }

    /// Access the underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably access the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consume the client and return the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }

    fn read_frame(&mut self, timeout: Duration) -> Result<ResponseFrame, ProtoError> {
        let mut buf = [0u8; RESPONSE_BUF_SIZE];
        let n = self.transport.read(&mut buf, timeout)?;
        parse_frame(&buf[..n])
    }

    fn read_until_okay(
        &mut self,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandResponse, ProtoError> {
        let mut info = Vec::new();
        let mut text = Vec::new();
        loop {
            match self.read_frame(timeout)? {
                ResponseFrame::Info(msg) => info.push(msg),
                ResponseFrame::Text(msg) => text.push(msg),
                ResponseFrame::Okay(message) => {
                    return Ok(CommandResponse {
                        message,
                        info,
                        text,
                    });
                }
                ResponseFrame::Fail(message) => {
                    return Err(ProtoError::RemoteFail {
                        command: command.to_string(),
                        message,
                        info,
                    });
                }
                ResponseFrame::Data(len) => {
                    return Err(ProtoError::Protocol(format!(
                        "unexpected DATA({len:#x}) response for command `{command}`"
                    )));
                }
            }
        }
    }

    fn read_until_data(
        &mut self,
        command: &str,
        timeout: Duration,
    ) -> Result<(u32, Vec<String>, Vec<String>), ProtoError> {
        let mut info = Vec::new();
        let mut text = Vec::new();
        loop {
            match self.read_frame(timeout)? {
                ResponseFrame::Info(msg) => info.push(msg),
                ResponseFrame::Text(msg) => text.push(msg),
                ResponseFrame::Data(len) => return Ok((len, info, text)),
                ResponseFrame::Fail(message) => {
                    return Err(ProtoError::RemoteFail {
                        command: command.to_string(),
                        message,
                        info,
                    });
                }
                ResponseFrame::Okay(msg) => {
                    return Err(ProtoError::Protocol(format!(
                        "unexpected OKAY(`{msg}`) while expecting DATA for `{command}`"
                    )));
                }
            }
        }
    }

    /// Send an arbitrary Fastboot command and collect `INFO`/`TEXT` until `OKAY` or `FAIL`.
    pub fn send_command(&mut self, command: &str) -> Result<CommandResponse, ProtoError> {
        self.send_command_with_timeout(command, self.cmd_timeout)
    }

    /// Send a Fastboot command with an explicit timeout.
    pub fn send_command_with_timeout(
        &mut self,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandResponse, ProtoError> {
        if command.is_empty() {
            return Err(ProtoError::InvalidArgument("empty Fastboot command".into()));
        }
        self.transport.write_all(command.as_bytes(), timeout)?;
        self.read_until_okay(command, timeout)
    }

    /// Query a single Fastboot variable (`getvar:<name>`).
    pub fn getvar(&mut self, name: &str) -> Result<String, ProtoError> {
        if name.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "variable name must not be empty".into(),
            ));
        }
        let resp = self.send_command(&format!("getvar:{name}"))?;
        Ok(resp.message)
    }

    /// Query all Fastboot variables (`getvar:all`) and parse `INFO` lines into a map.
    pub fn getvar_all(
        &mut self,
    ) -> Result<(BTreeMap<String, String>, CommandResponse), ProtoError> {
        let resp = self.send_command("getvar:all")?;
        let vars = parse_getvar_all_lines(&resp.info);
        Ok((vars, resp))
    }

    /// Query device status via `getvar:all`, falling back to individual targeted
    /// variables if a minimal bootloader does not support `getvar:all`.
    pub fn status(
        &mut self,
        usb_serial: Option<&str>,
        custom_bootloader_markers: &[&str],
    ) -> Result<DeviceStatus, ProtoError> {
        let vars = match self.getvar_all() {
            Ok((vars, _)) if !vars.is_empty() => vars,
            Ok(_) | Err(ProtoError::RemoteFail { .. }) => {
                let mut fallback = BTreeMap::new();
                for key in [
                    "serialno",
                    "product",
                    "current-slot",
                    "max-download-size",
                    "is-userspace",
                    "version",
                    "version-bootloader",
                    "unlocked",
                    "secure",
                ] {
                    if let Ok(val) = self.getvar(key) {
                        fallback.insert(key.to_string(), val);
                    }
                }
                fallback
            }
            Err(e) => return Err(e),
        };
        Ok(build_device_status(
            &vars,
            usb_serial,
            custom_bootloader_markers,
        ))
    }

    /// Send an AOSP-compliant OEM command (`oem <args>` separated by spaces, never `:`).
    pub fn oem(&mut self, args: &[&str]) -> Result<CommandResponse, ProtoError> {
        if args.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "oem requires at least one argument".into(),
            ));
        }
        let cmd = format!("oem {}", args.join(" "));
        self.send_command(&cmd)
    }

    /// Send an AOSP-compliant `flashing <op>` command directly (never prefixed with `oem`).
    pub fn flashing(&mut self, op: &str) -> Result<CommandResponse, ProtoError> {
        let trimmed = op.trim();
        if trimmed.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "flashing operation must not be empty".into(),
            ));
        }
        self.send_command(&format!("flashing {trimmed}"))
    }

    /// Execute a reboot command, treating an explicit `FAIL` as an error while
    /// treating a post-send USB disconnect or read timeout as success.
    pub fn reboot(&mut self, kind: RebootKind) -> Result<RebootResult, ProtoError> {
        let cmd = kind.wire_command();
        self.transport.write_all(cmd.as_bytes(), self.cmd_timeout)?;

        let mut info = Vec::new();
        loop {
            match self.read_frame(self.reboot_timeout) {
                Ok(ResponseFrame::Info(msg)) => info.push(msg),
                Ok(ResponseFrame::Text(msg)) => info.push(msg),
                Ok(ResponseFrame::Okay(message)) => {
                    return Ok(RebootResult {
                        command: cmd.to_string(),
                        acknowledged: true,
                        disconnected_after_send: false,
                        message,
                        info,
                    });
                }
                Ok(ResponseFrame::Fail(message)) => {
                    return Err(ProtoError::RemoteFail {
                        command: cmd.to_string(),
                        message,
                        info,
                    });
                }
                Ok(ResponseFrame::Data(len)) => {
                    return Err(ProtoError::Protocol(format!(
                        "unexpected DATA({len:#x}) during `{cmd}`"
                    )));
                }
                Err(ProtoError::Disconnected(_)) | Err(ProtoError::Timeout) => {
                    return Ok(RebootResult {
                        command: cmd.to_string(),
                        acknowledged: false,
                        disconnected_after_send: true,
                        message: String::new(),
                        info,
                    });
                }
                Err(other) => return Err(other),
            }
        }
    }

    /// Download a payload of exact length `size` to the device (`download:<hex8>`).
    pub fn download_reader<R: Read>(
        &mut self,
        reader: &mut R,
        size: u32,
    ) -> Result<CommandResponse, ProtoError> {
        let cmd = format!("download:{size:08x}");
        self.transport.write_all(cmd.as_bytes(), self.cmd_timeout)?;

        let (data_len, mut info, mut text) = self.read_until_data(&cmd, self.cmd_timeout)?;
        if data_len != size {
            return Err(ProtoError::SizeMismatch {
                expected: u64::from(size),
                actual: u64::from(data_len),
            });
        }

        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        let mut remaining = size as usize;
        while remaining > 0 {
            let want = remaining.min(buf.len());
            let mut filled = 0usize;
            while filled < want {
                let read_n = reader
                    .read(&mut buf[filled..want])
                    .map_err(|e| ProtoError::Io(format!("failed reading download payload: {e}")))?;
                if read_n == 0 {
                    return Err(ProtoError::SizeMismatch {
                        expected: u64::from(size),
                        actual: (size as usize - remaining + filled) as u64,
                    });
                }
                filled += read_n;
            }
            self.transport.write_all(&buf[..filled], self.io_timeout)?;
            remaining -= filled;
        }

        let mut resp = self.read_until_okay(&cmd, self.io_timeout)?;
        info.append(&mut resp.info);
        text.append(&mut resp.text);
        Ok(CommandResponse {
            message: resp.message,
            info,
            text,
        })
    }

    /// Convenience wrapper around [`Self::download_reader`] for an in-memory byte slice.
    pub fn download_bytes(&mut self, data: &[u8]) -> Result<CommandResponse, ProtoError> {
        let size = u32::try_from(data.len()).map_err(|_| {
            ProtoError::InvalidArgument(format!(
                "download payload {} bytes exceeds 32-bit Fastboot download limit",
                data.len()
            ))
        })?;
        let mut cursor = std::io::Cursor::new(data);
        self.download_reader(&mut cursor, size)
    }

    /// Stream a raw image from `reader` and flash it to `partition`.
    ///
    /// Rejects Android Sparse images (`0xED26FF3A`) with [`ProtoError::SparseImageUnsupported`]
    /// prior to issuing any Fastboot wire commands.
    pub fn flash_reader<R: Read>(
        &mut self,
        partition: &str,
        reader: &mut R,
        size: u64,
    ) -> Result<CommandResponse, ProtoError> {
        if partition.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "partition name must not be empty".into(),
            ));
        }

        // Peek leading bytes to reject Android Sparse images before sending anything on USB.
        let peek_len = (size.min(4)) as usize;
        let mut header = vec![0u8; peek_len];
        if peek_len > 0 {
            reader
                .read_exact(&mut header)
                .map_err(|e| ProtoError::Io(format!("failed reading image header: {e}")))?;
            if is_android_sparse(&header) {
                return Err(ProtoError::SparseImageUnsupported {
                    magic: ANDROID_SPARSE_MAGIC,
                });
            }
        }

        let size_u32 = u32::try_from(size).map_err(|_| {
            ProtoError::InvalidArgument(format!(
                "raw image size {size} bytes exceeds single Fastboot download limit (4 GiB)"
            ))
        })?;

        let mut chained = std::io::Cursor::new(header).chain(reader);
        let mut dl_resp = self.download_reader(&mut chained, size_u32)?;
        let mut flash_resp =
            self.send_command_with_timeout(&format!("flash:{partition}"), self.io_timeout)?;
        dl_resp.info.append(&mut flash_resp.info);
        dl_resp.text.append(&mut flash_resp.text);
        Ok(CommandResponse {
            message: flash_resp.message,
            info: dl_resp.info,
            text: dl_resp.text,
        })
    }

    /// Convenience wrapper around [`Self::flash_reader`] for an in-memory raw image.
    pub fn flash_bytes(
        &mut self,
        partition: &str,
        data: &[u8],
    ) -> Result<CommandResponse, ProtoError> {
        let mut cursor = std::io::Cursor::new(data);
        self.flash_reader(partition, &mut cursor, data.len() as u64)
    }

    /// Download a boot image and execute `boot`.
    pub fn boot_reader<R: Read>(
        &mut self,
        reader: &mut R,
        size: u64,
    ) -> Result<CommandResponse, ProtoError> {
        let size_u32 = u32::try_from(size).map_err(|_| {
            ProtoError::InvalidArgument(format!(
                "boot image size {size} bytes exceeds single Fastboot download limit"
            ))
        })?;
        let mut dl_resp = self.download_reader(reader, size_u32)?;
        let mut boot_resp = self.send_command("boot")?;
        dl_resp.info.append(&mut boot_resp.info);
        dl_resp.text.append(&mut boot_resp.text);
        Ok(CommandResponse {
            message: boot_resp.message,
            info: dl_resp.info,
            text: dl_resp.text,
        })
    }

    /// Convenience wrapper around [`Self::boot_reader`] for an in-memory boot image.
    pub fn boot_bytes(&mut self, data: &[u8]) -> Result<CommandResponse, ProtoError> {
        let mut cursor = std::io::Cursor::new(data);
        self.boot_reader(&mut cursor, data.len() as u64)
    }

    /// Erase a partition (`erase:<partition>`).
    pub fn erase(&mut self, partition: &str) -> Result<CommandResponse, ProtoError> {
        if partition.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "partition name must not be empty".into(),
            ));
        }
        self.send_command_with_timeout(&format!("erase:{partition}"), self.io_timeout)
    }

    /// Set the active A/B slot (`set_active:<slot>`).
    pub fn set_active(&mut self, slot: &str) -> Result<CommandResponse, ProtoError> {
        if slot.is_empty() {
            return Err(ProtoError::InvalidArgument("slot must not be empty".into()));
        }
        self.send_command(&format!("set_active:{slot}"))
    }

    /// Resume normal boot (`continue`).
    pub fn continue_boot(&mut self) -> Result<CommandResponse, ProtoError> {
        self.send_command("continue")
    }

    /// Receive data from the device via the `upload` wire primitive.
    pub fn upload(&mut self) -> Result<(Vec<u8>, CommandResponse), ProtoError> {
        self.transport.write_all(b"upload", self.cmd_timeout)?;
        let (len, mut info, mut text) = self.read_until_data("upload", self.cmd_timeout)?;
        let payload = self.read_exact_bytes(len as usize, self.io_timeout)?;
        let mut resp = self.read_until_okay("upload", self.io_timeout)?;
        info.append(&mut resp.info);
        text.append(&mut resp.text);
        Ok((
            payload,
            CommandResponse {
                message: resp.message,
                info,
                text,
            },
        ))
    }

    /// Read a window of bytes from a partition via `fetch:<partition>:0x<offset>:0x<size>`.
    pub fn fetch_chunk(
        &mut self,
        partition: &str,
        offset: u64,
        size: u32,
    ) -> Result<(Vec<u8>, CommandResponse), ProtoError> {
        if partition.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "partition name must not be empty".into(),
            ));
        }
        let cmd = format!("fetch:{partition}:0x{offset:08x}:0x{size:08x}");
        self.transport.write_all(cmd.as_bytes(), self.cmd_timeout)?;
        let (len, mut info, mut text) = self.read_until_data(&cmd, self.cmd_timeout)?;
        let payload = self.read_exact_bytes(len as usize, self.io_timeout)?;
        let mut resp = self.read_until_okay(&cmd, self.io_timeout)?;
        info.append(&mut resp.info);
        text.append(&mut resp.text);
        Ok((
            payload,
            CommandResponse {
                message: resp.message,
                info,
                text,
            },
        ))
    }

    fn read_exact_bytes(&mut self, len: usize, timeout: Duration) -> Result<Vec<u8>, ProtoError> {
        let mut out = vec![0u8; len];
        let mut offset = 0usize;
        while offset < len {
            let n = self.transport.read(&mut out[offset..], timeout)?;
            if n == 0 {
                return Err(ProtoError::Disconnected(
                    "unexpected EOF during bulk IN transfer".into(),
                ));
            }
            offset += n;
        }
        Ok(out)
    }
}
