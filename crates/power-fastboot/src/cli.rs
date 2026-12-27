use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[cfg(all(feature = "guard", feature = "mtk-diag"))]
const TOP_HELP_TEMPLATE: &str = "\
Power Fastboot (fastboot) {version} - Cross-platform Rust Fastboot CLI
Usage: fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices [-l], status, wait, getvar, flash, boot, erase, fetch
Control:   reboot [bootloader|fastboot|recovery], set_active, continue
Advanced:  oem, flashing, diag

Options:
  -s, --serial <ID>    Target device serial (env: ANDROID_SERIAL)
      --slot <SLOT>    Target A/B slot (a|b|other|all)
  -S <SIZE>            Sparse split threshold (e.g. 128M, 0=disable)
      --json           Emit structured JSON output
      --policy <PATH>  Safety policy TOML (or --no-policy)
  -h, --help / -V      Show help (`fastboot <cmd> --help`) or version
";

#[cfg(all(feature = "guard", not(feature = "mtk-diag")))]
const TOP_HELP_TEMPLATE: &str = "\
Power Fastboot (fastboot) {version} - Cross-platform Rust Fastboot CLI
Usage: fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices [-l], status, wait, getvar, flash, boot, erase, fetch
Control:   reboot [bootloader|fastboot|recovery], set_active, continue
Advanced:  oem, flashing

Options:
  -s, --serial <ID>    Target device serial (env: ANDROID_SERIAL)
      --slot <SLOT>    Target A/B slot (a|b|other|all)
  -S <SIZE>            Sparse split threshold (e.g. 128M, 0=disable)
      --json           Emit structured JSON output
      --policy <PATH>  Safety policy TOML (or --no-policy)
  -h, --help / -V      Show help (`fastboot <cmd> --help`) or version
";

#[cfg(all(not(feature = "guard"), feature = "mtk-diag"))]
const TOP_HELP_TEMPLATE: &str = "\
Power Fastboot (fastboot) {version} - Cross-platform Rust Fastboot CLI
Usage: fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices [-l], status, wait, getvar, flash, boot, erase, fetch
Control:   reboot [bootloader|fastboot|recovery], set_active, continue
Advanced:  oem, flashing, diag

Options:
  -s, --serial <ID>    Target device serial (env: ANDROID_SERIAL)
      --slot <SLOT>    Target A/B slot (a|b|other|all)
  -S <SIZE>            Sparse split threshold (e.g. 128M, 0=disable)
      --json           Emit structured JSON output
  -h, --help / -V      Show help (`fastboot <cmd> --help`) or version
";

#[cfg(all(not(feature = "guard"), not(feature = "mtk-diag")))]
const TOP_HELP_TEMPLATE: &str = "\
Power Fastboot (fastboot) {version} - Cross-platform Rust Fastboot CLI
Usage: fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices [-l], status, wait, getvar, flash, boot, erase, fetch
Control:   reboot [bootloader|fastboot|recovery], set_active, continue
Advanced:  oem, flashing

Options:
  -s, --serial <ID>    Target device serial (env: ANDROID_SERIAL)
      --slot <SLOT>    Target A/B slot (a|b|other|all)
  -S <SIZE>            Sparse split threshold (e.g. 128M, 0=disable)
      --json           Emit structured JSON output
  -h, --help / -V      Show help (`fastboot <cmd> --help`) or version
";

#[derive(Debug, Parser)]
#[command(
    name = "fastboot",
    version = env!("CARGO_PKG_VERSION"),
    long_version = concat!("Power Fastboot (fastboot) ", env!("CARGO_PKG_VERSION")),
    about = "Power Fastboot — cross-platform Rust Fastboot CLI",
    help_template = TOP_HELP_TEMPLATE,
    propagate_version = false,
)]
pub struct Cli {
    /// Target device serial number.
    #[arg(short = 's', long = "serial", global = true, env = "ANDROID_SERIAL")]
    pub serial: Option<String>,

    /// Target A/B slot (`a`, `b`, `other`, or `all`).
    #[arg(long = "slot", global = true)]
    pub slot: Option<String>,

    /// Override sparse split size (e.g. `128M`, `256M`, or `0` to disable auto-sparse).
    #[arg(short = 'S', long = "sparse-size", global = true)]
    pub sparse_size: Option<String>,

    /// Wipe userdata/cache after operation (official fastboot compatibility flag).
    #[arg(short = 'w', long = "wipe", global = true)]
    pub wipe: bool,

    /// Force flash operation even if compatibility checks warn.
    #[arg(long = "force", global = true)]
    pub force: bool,

    /// Disable dm-verity (subject to safety policy).
    #[arg(long = "disable-verity", global = true)]
    pub disable_verity: bool,

    /// Disable AVB verification (subject to safety policy).
    #[arg(long = "disable-verification", global = true)]
    pub disable_verification: bool,

    /// Emit structured JSON output.
    #[arg(long = "json", global = true)]
    pub json: bool,

    /// Path to a TOML safety policy file.
    #[cfg(feature = "guard")]
    #[arg(long = "policy", global = true, env = "POWER_FASTBOOT_POLICY")]
    pub policy: Option<PathBuf>,

    /// Explicitly disable automatic discovery of .fastboot-policy.toml.
    #[cfg(feature = "guard")]
    #[arg(long = "no-policy", global = true)]
    pub no_policy: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List connected Fastboot USB devices.
    Devices {
        /// Include USB VID:PID, interface number, and bus topology.
        #[arg(short = 'l', long = "long")]
        long: bool,
    },

    /// Query device mode, active slot, download limit, and bootloader metadata.
    Status,

    /// Passively wait for a Fastboot device to come online and optionally check slot fallback.
    Wait {
        /// Maximum seconds to wait for a device (default: 258s).
        #[arg(long = "timeout", default_value_t = 258)]
        timeout: u64,

        /// Polling interval in milliseconds.
        #[arg(long = "poll-ms", default_value_t = 250)]
        poll_ms: u64,

        /// Expected active slot (`a` or `b`); reports SLOT_FALLBACK on mismatch.
        #[arg(long = "expect-slot")]
        expect_slot: Option<String>,
    },

    /// Read a Fastboot bootloader variable (`getvar all` reads all variables).
    Getvar {
        /// Variable name, or `all`.
        name: String,
    },

    /// Flash a raw or Android Sparse image to a partition (auto-splits large images).
    Flash {
        /// Target partition name (e.g. `boot_a` or `boot` with `--slot`).
        partition: String,

        /// Path to the raw or Android Sparse image file.
        image: PathBuf,
    },

    /// Download and temporarily boot a kernel or boot image.
    Boot {
        /// Path to the boot image file.
        image: PathBuf,

        /// Erase `expdb` before booting to capture a clean crash/boot log.
        #[arg(long = "erase-expdb")]
        erase_expdb: bool,
    },

    /// Erase a target partition.
    Erase {
        /// Target partition name.
        partition: String,
    },

    /// Reboot device into system, bootloader, fastbootd, or recovery.
    Reboot {
        /// Optional reboot target: `bootloader`, `fastboot`, or `recovery`.
        target: Option<String>,

        /// Erase `expdb` before rebooting.
        #[arg(long = "erase-expdb")]
        erase_expdb: bool,
    },

    /// Reboot device back into the bootloader.
    #[command(name = "reboot-bootloader")]
    RebootBootloader {
        /// Erase `expdb` before rebooting.
        #[arg(long = "erase-expdb")]
        erase_expdb: bool,
    },

    /// Reboot device into userspace fastbootd.
    #[command(name = "reboot-fastboot")]
    RebootFastboot {
        /// Erase `expdb` before rebooting.
        #[arg(long = "erase-expdb")]
        erase_expdb: bool,
    },

    /// Reboot device into recovery mode.
    #[command(name = "reboot-recovery")]
    RebootRecovery {
        /// Erase `expdb` before rebooting.
        #[arg(long = "erase-expdb")]
        erase_expdb: bool,
    },

    /// Set the active A/B slot (`a` or `b`).
    #[command(name = "set_active", visible_alias = "set-active")]
    SetActive {
        /// Target slot (`a` or `b`).
        slot: String,
    },

    /// Continue normal boot sequence.
    Continue,

    /// Send an OEM command (`oem <args>` separated by spaces).
    Oem {
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Send a direct `flashing <op>` command (without an `oem` prefix).
    Flashing {
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Stream a partition region to a file in bounded windows (default 32 KiB).
    Fetch {
        /// Partition name (e.g. `expdb`).
        partition: String,

        /// Destination file path.
        output: PathBuf,

        /// Window size per fetch request (e.g. `32K`, `64K`, `0x8000`; default `32K`).
        #[arg(long = "chunk-size", default_value = "32K")]
        chunk_size: String,

        /// Starting byte offset (decimal, `0x` hex, or `K`/`M`/`G` suffix; default `0`).
        #[arg(long = "offset", default_value = "0")]
        offset: String,

        /// Total bytes to fetch (defaults to `getvar:partition-size:<partition>`).
        #[arg(long = "size")]
        size: Option<String>,
    },

    /// Analyze MediaTek `expdb` circular logs and AEE fault fingerprints (`mtk-diag`).
    #[cfg(feature = "mtk-diag")]
    Diag {
        /// Analyze a local `expdb` dump file offline (omit to fetch live over USB).
        #[arg(long = "file")]
        file: Option<PathBuf>,

        /// Byte offset when fetching `expdb` live (defaults to 2 MiB tail if 128 MiB).
        #[arg(long = "offset")]
        offset: Option<String>,

        /// Byte length when fetching `expdb` live (default `2M` for tail).
        #[arg(long = "size")]
        size: Option<String>,

        /// Window size per live fetch request (default `32K`).
        #[arg(long = "chunk-size", default_value = "32K")]
        chunk_size: String,

        /// Optional path to save the fetched live `expdb` dump.
        #[arg(long = "save")]
        save: Option<PathBuf>,
    },
}

/// Parse a byte size supporting decimal, `0x` hex, and `K`/`KiB`/`M`/`MiB`/`G`/`GiB` suffixes.
pub fn parse_size_bytes(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("size must not be empty".into());
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex size `{raw}`: {e}"));
    }

    let lower = s.to_ascii_lowercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = lower.strip_suffix("gib") {
        (n, 1024 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024)
    } else if let Some(n) = lower.strip_suffix('g') {
        (n, 1024 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('k') {
        (n, 1024)
    } else {
        (lower.as_str(), 1)
    };

    let base: u64 = num_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid numeric size `{raw}`: {e}"))?;
    base.checked_mul(mult)
        .ok_or_else(|| format!("size `{raw}` overflows u64"))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn top_level_help_is_at_most_15_lines() {
        let mut cmd = Cli::command();
        let help = cmd.render_help().to_string();
        let line_count = help.lines().count();
        assert!(
            line_count <= 15,
            "top-level --help has {line_count} lines (max 15):\n{help}"
        );
        assert!(help.contains("Power Fastboot (fastboot)"));
        assert!(help.contains("Usage: fastboot "));
    }

    #[test]
    fn parse_size_supports_suffixes_and_hex() {
        assert_eq!(parse_size_bytes("0").unwrap(), 0);
        assert_eq!(parse_size_bytes("32K").unwrap(), 32 * 1024);
        assert_eq!(parse_size_bytes("32kib").unwrap(), 32 * 1024);
        assert_eq!(parse_size_bytes("128M").unwrap(), 128 * 1024 * 1024);
        assert_eq!(parse_size_bytes("1G").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_size_bytes("0x8000").unwrap(), 32768);
        assert!(parse_size_bytes("bad").is_err());
    }

    #[test]
    fn official_flags_and_reboot_targets_parse() {
        let c1 = Cli::try_parse_from([
            "fastboot",
            "-s",
            "TESTSERIAL00001",
            "--slot",
            "a",
            "-S",
            "128M",
            "flash",
            "boot",
            "boot.img",
        ])
        .unwrap();
        assert_eq!(c1.serial.as_deref(), Some("TESTSERIAL00001"));
        assert_eq!(c1.slot.as_deref(), Some("a"));
        assert_eq!(c1.sparse_size.as_deref(), Some("128M"));

        let c2 = Cli::try_parse_from(["fastboot", "reboot", "bootloader"]).unwrap();
        assert!(
            matches!(c2.command, Command::Reboot { target: Some(ref t), .. } if t == "bootloader")
        );

        let c3 = Cli::try_parse_from(["fastboot", "devices", "-l"]).unwrap();
        assert!(matches!(c3.command, Command::Devices { long: true }));

        let c4 = Cli::try_parse_from([
            "fastboot",
            "flash",
            "boot_a",
            "boot.img",
            "--disable-verification",
        ])
        .unwrap();
        assert!(c4.disable_verification);
    }
}
