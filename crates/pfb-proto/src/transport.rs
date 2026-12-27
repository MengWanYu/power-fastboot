use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::device_mode::{build_device_status, parse_fastboot_size, DeviceStatus};
use crate::frame::{parse_frame, parse_getvar_all_lines, CommandResponse, ResponseFrame};
use crate::sparse::{
    is_android_sparse, plan_raw_splits, plan_sparse_splits, SplitReader, DEFAULT_SPARSE_LIMIT,
};
use crate::ProtoError;

/// Default timeout for standard Fastboot control commands.
pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for bulk payload transfers and flashing operations.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Default timeout waiting for a reboot acknowledgment before treating
/// disconnect/timeout as a successful reboot.
pub const DEFAULT_REBOOT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default chunk size for windowed `fetch` (32 KiB).
pub const DEFAULT_FETCH_CHUNK_SIZE: u32 = 32 * 1024;

/// Maximum size of a single Fastboot response frame buffer.
pub const RESPONSE_BUF_SIZE: usize = 512;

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

/// Wire syntax variants for Fastboot `fetch` across AOSP and vendor bootloaders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchWireFormat {
    /// Standard AOSP 3-arg hex with `0x`: `fetch:<part>:0x<offset>:0x<size>`.
    AospHex0x,
    /// 3-arg plain hex without `0x`: `fetch:<part>:<offset>:<size>`.
    PlainHex,
    /// Offset via `getvar:zofs:<offset_hex8>` followed by `fetch:<part>`.
    ZofsThenFetch,
}

/// Parameters controlling a windowed `fetch` transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchOptions {
    /// Starting byte offset inside the partition.
    pub offset: u64,
    /// Total bytes to fetch (`None` queries `getvar:partition-size:<part>`).
    pub size: Option<u64>,
    /// Window size per `fetch` request (default 32 KiB).
    pub chunk_size: u32,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            offset: 0,
            size: None,
            chunk_size: DEFAULT_FETCH_CHUNK_SIZE,
        }
    }
}

/// Summary report returned after a completed windowed `fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReport {
    pub partition: String,
    pub offset: u64,
    pub bytes_fetched: u64,
    pub chunks: usize,
    pub chunk_size: u32,
    pub elapsed_ms: u64,
    pub wire_format: FetchWireFormat,
}

/// Summary report returned after a raw or sparse-split `flash` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashReport {
    pub partition: String,
    pub input_bytes: u64,
    pub chunks_flashed: usize,
    pub used_sparse: bool,
    pub info: Vec<String>,
    pub text: Vec<String>,
}

struct DataHeader {
    len: u32,
    trailing: Vec<u8>,
    info: Vec<String>,
    text: Vec<String>,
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
                ResponseFrame::Data { len, .. } => {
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
    ) -> Result<DataHeader, ProtoError> {
        let mut info = Vec::new();
        let mut text = Vec::new();
        loop {
            match self.read_frame(timeout)? {
                ResponseFrame::Info(msg) => info.push(msg),
                ResponseFrame::Text(msg) => text.push(msg),
                ResponseFrame::Data { len, trailing } => {
                    return Ok(DataHeader {
                        len,
                        trailing,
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

    /// Query `max-download-size` from the device, returning `None` if unsupported.
    pub fn max_download_size(&mut self) -> Option<u64> {
        self.getvar("max-download-size")
            .ok()
            .and_then(|v| parse_fastboot_size(&v))
            .filter(|&n| n > 0)
    }

    /// Query `partition-size:<partition>` from the device.
    pub fn partition_size(&mut self, partition: &str) -> Result<u64, ProtoError> {
        let raw = self.getvar(&format!("partition-size:{partition}"))?;
        parse_fastboot_size(&raw).ok_or_else(|| {
            ProtoError::Protocol(format!("invalid partition-size for `{partition}`: `{raw}`"))
        })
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
                Ok(ResponseFrame::Data { len, .. }) => {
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

        let DataHeader {
            len: data_len,
            trailing: _trailing,
            mut info,
            mut text,
        } = self.read_until_data(&cmd, self.cmd_timeout)?;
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

    /// Flash a seekable image (raw or Android Sparse) to `partition`.
    ///
    /// - Existing Android Sparse images (`0xED26FF3A`) exceeding `max_download_size`
    ///   are automatically split into multiple valid sub-sparse transfers.
    /// - Raw images exceeding `max_download_size` (unless `disable_auto_sparse` is
    ///   true) are automatically encoded into Android Sparse chunks and streamed.
    /// - Small raw images or images with `disable_auto_sparse` stream directly.
    pub fn flash_stream<R: Read + Seek>(
        &mut self,
        partition: &str,
        reader: &mut R,
        size: u64,
        max_download_size: Option<u64>,
        disable_auto_sparse: bool,
    ) -> Result<FlashReport, ProtoError> {
        if partition.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "partition name must not be empty".into(),
            ));
        }

        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| ProtoError::Io(format!("seek image start failed: {e}")))?;
        let mut magic = [0u8; 4];
        let magic_n = if size >= 4 {
            reader
                .read_exact(&mut magic)
                .map_err(|e| ProtoError::Io(format!("read image header failed: {e}")))?;
            4
        } else {
            0
        };
        let input_is_sparse = magic_n == 4 && is_android_sparse(&magic);

        let limit = max_download_size
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_SPARSE_LIMIT);

        let mut all_info = Vec::new();
        let mut all_text = Vec::new();

        if input_is_sparse && size > limit {
            let splits = plan_sparse_splits(reader, limit)?;
            let count = splits.len();
            for split in &splits {
                let split_size = u32::try_from(split.sparse_size()).map_err(|_| {
                    ProtoError::Sparse(format!(
                        "sparse split size {} exceeds u32",
                        split.sparse_size()
                    ))
                })?;
                let mut sr = SplitReader::new(reader, size, split);
                let mut dl = self.download_reader(&mut sr, split_size)?;
                let mut fl =
                    self.send_command_with_timeout(&format!("flash:{partition}"), self.io_timeout)?;
                all_info.append(&mut dl.info);
                all_text.append(&mut dl.text);
                all_info.append(&mut fl.info);
                all_text.append(&mut fl.text);
            }
            return Ok(FlashReport {
                partition: partition.to_string(),
                input_bytes: size,
                chunks_flashed: count,
                used_sparse: true,
                info: all_info,
                text: all_text,
            });
        }

        if !input_is_sparse && !disable_auto_sparse && size > limit {
            let splits = plan_raw_splits(size, limit)?;
            let count = splits.len();
            for split in &splits {
                let split_size = u32::try_from(split.sparse_size()).map_err(|_| {
                    ProtoError::Sparse(format!(
                        "auto-sparse split size {} exceeds u32",
                        split.sparse_size()
                    ))
                })?;
                let mut sr = SplitReader::new(reader, size, split);
                let mut dl = self.download_reader(&mut sr, split_size)?;
                let mut fl =
                    self.send_command_with_timeout(&format!("flash:{partition}"), self.io_timeout)?;
                all_info.append(&mut dl.info);
                all_text.append(&mut dl.text);
                all_info.append(&mut fl.info);
                all_text.append(&mut fl.text);
            }
            return Ok(FlashReport {
                partition: partition.to_string(),
                input_bytes: size,
                chunks_flashed: count,
                used_sparse: true,
                info: all_info,
                text: all_text,
            });
        }

        // Direct single download + flash (small raw, or small sparse fitting in one transfer).
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| ProtoError::Io(format!("rewind image failed: {e}")))?;
        let size_u32 = u32::try_from(size).map_err(|_| {
            ProtoError::InvalidArgument(format!(
                "image size {size} bytes exceeds single Fastboot download limit (4 GiB)"
            ))
        })?;
        let mut dl = self.download_reader(reader, size_u32)?;
        let mut fl =
            self.send_command_with_timeout(&format!("flash:{partition}"), self.io_timeout)?;
        all_info.append(&mut dl.info);
        all_text.append(&mut dl.text);
        all_info.append(&mut fl.info);
        all_text.append(&mut fl.text);

        Ok(FlashReport {
            partition: partition.to_string(),
            input_bytes: size,
            chunks_flashed: 1,
            used_sparse: input_is_sparse,
            info: all_info,
            text: all_text,
        })
    }

    /// Convenience wrapper around [`Self::flash_stream`] for an in-memory image.
    pub fn flash_bytes(
        &mut self,
        partition: &str,
        data: &[u8],
        max_download_size: Option<u64>,
        disable_auto_sparse: bool,
    ) -> Result<FlashReport, ProtoError> {
        let mut cursor = std::io::Cursor::new(data);
        self.flash_stream(
            partition,
            &mut cursor,
            data.len() as u64,
            max_download_size,
            disable_auto_sparse,
        )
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
        let DataHeader {
            len,
            trailing,
            mut info,
            mut text,
        } = self.read_until_data("upload", self.cmd_timeout)?;
        let (payload, mut resp) =
            self.read_data_payload_and_okay("upload", len as usize, trailing)?;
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

    /// Read a single window from a partition using the standard AOSP `fetch` command.
    pub fn fetch_chunk(
        &mut self,
        partition: &str,
        offset: u64,
        size: u32,
    ) -> Result<(Vec<u8>, CommandResponse), ProtoError> {
        self.fetch_chunk_with_format(partition, offset, size, FetchWireFormat::AospHex0x)
    }

    /// Read a single window from a partition using a specific [`FetchWireFormat`].
    pub fn fetch_chunk_with_format(
        &mut self,
        partition: &str,
        offset: u64,
        size: u32,
        format: FetchWireFormat,
    ) -> Result<(Vec<u8>, CommandResponse), ProtoError> {
        if partition.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "partition name must not be empty".into(),
            ));
        }

        let cmd = match format {
            FetchWireFormat::AospHex0x => {
                format!("fetch:{partition}:0x{offset:08x}:0x{size:08x}")
            }
            FetchWireFormat::PlainHex => {
                format!("fetch:{partition}:{offset:08x}:{size:08x}")
            }
            FetchWireFormat::ZofsThenFetch => {
                self.send_command(&format!("getvar:zofs:{offset:08x}"))?;
                format!("fetch:{partition}")
            }
        };

        self.transport.write_all(cmd.as_bytes(), self.cmd_timeout)?;
        let DataHeader {
            len,
            trailing,
            mut info,
            mut text,
        } = self.read_until_data(&cmd, self.cmd_timeout)?;
        let (payload, mut resp) = self.read_data_payload_and_okay(&cmd, len as usize, trailing)?;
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

    /// Stream a partition region to `writer` in bounded windows (default 32 KiB).
    ///
    /// Automatically negotiates the wire format on the first window (`AospHex0x` ->
    /// `PlainHex` -> `ZofsThenFetch`) when a bootloader rejects a specific `fetch`
    /// syntax with `FAIL`, while never swallowing transport disconnects or timeouts.
    pub fn fetch_windowed<W: Write>(
        &mut self,
        partition: &str,
        writer: &mut W,
        opts: &FetchOptions,
    ) -> Result<FetchReport, ProtoError> {
        if partition.is_empty() {
            return Err(ProtoError::InvalidArgument(
                "partition name must not be empty".into(),
            ));
        }
        if opts.chunk_size == 0 {
            return Err(ProtoError::InvalidArgument(
                "fetch chunk_size must be > 0".into(),
            ));
        }

        let start = Instant::now();
        let total_size = match opts.size {
            Some(sz) => sz,
            None => {
                let part_sz = self.partition_size(partition)?;
                part_sz.checked_sub(opts.offset).ok_or_else(|| {
                    ProtoError::InvalidArgument(format!(
                        "fetch offset 0x{:x} exceeds partition `{partition}` size 0x{:x}",
                        opts.offset, part_sz
                    ))
                })?
            }
        };

        if total_size == 0 {
            writer
                .flush()
                .map_err(|e| ProtoError::Io(format!("flush fetch output failed: {e}")))?;
            return Ok(FetchReport {
                partition: partition.to_string(),
                offset: opts.offset,
                bytes_fetched: 0,
                chunks: 0,
                chunk_size: opts.chunk_size,
                elapsed_ms: start.elapsed().as_millis() as u64,
                wire_format: FetchWireFormat::AospHex0x,
            });
        }

        let mut negotiated: Option<FetchWireFormat> = None;
        let mut cur_offset = opts.offset;
        let mut remaining = total_size;
        let mut chunks = 0usize;
        let mut bytes_fetched = 0u64;

        while remaining > 0 {
            let want = remaining.min(u64::from(opts.chunk_size)) as u32;
            let (mut chunk, fmt) = if let Some(fmt) = negotiated {
                let (data, _) = self.fetch_chunk_with_format(partition, cur_offset, want, fmt)?;
                (data, fmt)
            } else {
                let mut last_fail: Option<ProtoError> = None;
                let mut chosen = None;
                for candidate in [
                    FetchWireFormat::AospHex0x,
                    FetchWireFormat::PlainHex,
                    FetchWireFormat::ZofsThenFetch,
                ] {
                    match self.fetch_chunk_with_format(partition, cur_offset, want, candidate) {
                        Ok((data, _)) => {
                            chosen = Some((data, candidate));
                            break;
                        }
                        Err(e @ ProtoError::RemoteFail { .. }) => {
                            last_fail = Some(e);
                        }
                        // Never retry disconnects, timeouts, or I/O errors across formats.
                        Err(fatal) => return Err(fatal),
                    }
                }
                match chosen {
                    Some(pair) => {
                        negotiated = Some(pair.1);
                        pair
                    }
                    None => {
                        return Err(last_fail.unwrap_or_else(|| {
                            ProtoError::Protocol("fetch format negotiation failed".into())
                        }));
                    }
                }
            };

            if chunk.is_empty() {
                return Err(ProtoError::SizeMismatch {
                    expected: total_size,
                    actual: bytes_fetched,
                });
            }

            // For zofs-style bootloaders that always return a fixed 32 KiB block even
            // when the final remaining tail is smaller, trim to `want`.
            if fmt == FetchWireFormat::ZofsThenFetch && chunk.len() > want as usize {
                chunk.truncate(want as usize);
            }

            if chunk.len() > want as usize {
                return Err(ProtoError::SizeMismatch {
                    expected: u64::from(want),
                    actual: chunk.len() as u64,
                });
            }

            writer
                .write_all(&chunk)
                .map_err(|e| ProtoError::Io(format!("failed writing fetched chunk: {e}")))?;

            let got = chunk.len() as u64;
            bytes_fetched += got;
            cur_offset += got;
            remaining -= got;
            chunks += 1;

            // If device returned fewer bytes than requested on a standard sized fetch,
            // do not silently report success when bytes are missing.
            if got < u64::from(want) && remaining > 0 {
                return Err(ProtoError::SizeMismatch {
                    expected: total_size,
                    actual: bytes_fetched,
                });
            }
        }

        writer
            .flush()
            .map_err(|e| ProtoError::Io(format!("flush fetch output failed: {e}")))?;

        Ok(FetchReport {
            partition: partition.to_string(),
            offset: opts.offset,
            bytes_fetched,
            chunks,
            chunk_size: opts.chunk_size,
            elapsed_ms: start.elapsed().as_millis() as u64,
            wire_format: negotiated.unwrap_or(FetchWireFormat::AospHex0x),
        })
    }

    fn read_data_payload_and_okay(
        &mut self,
        command: &str,
        expected_len: usize,
        trailing: Vec<u8>,
    ) -> Result<(Vec<u8>, CommandResponse), ProtoError> {
        let mut out = vec![0u8; expected_len];
        let mut filled = 0usize;
        let mut leftover: Vec<u8> = Vec::new();

        if !trailing.is_empty() {
            let take = trailing.len().min(expected_len);
            out[..take].copy_from_slice(&trailing[..take]);
            filled += take;
            if trailing.len() > take {
                leftover.extend_from_slice(&trailing[take..]);
            }
        }

        while filled < expected_len {
            let n = self.transport.read(&mut out[filled..], self.io_timeout)?;
            if n == 0 {
                return Err(ProtoError::Disconnected(
                    "unexpected EOF during bulk IN transfer".into(),
                ));
            }
            filled += n;
        }

        if !leftover.is_empty() {
            match parse_frame(&leftover)? {
                ResponseFrame::Okay(message) => {
                    return Ok((
                        out,
                        CommandResponse {
                            message,
                            info: Vec::new(),
                            text: Vec::new(),
                        },
                    ));
                }
                ResponseFrame::Fail(message) => {
                    return Err(ProtoError::RemoteFail {
                        command: command.to_string(),
                        message,
                        info: Vec::new(),
                    });
                }
                _ => {}
            }
        }

        let resp = self.read_until_okay(command, self.io_timeout)?;
        Ok((out, resp))
    }
}
