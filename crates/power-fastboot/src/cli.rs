use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[cfg(all(feature = "guard", feature = "mtk-diag"))]
const TOP_HELP_TEMPLATE: &str = "\
power-fastboot {version} - Cross-platform Rust Fastboot CLI
Usage: power-fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices, status, wait, getvar, flash, boot, erase
Control:   reboot, reboot-bootloader, reboot-fastboot, reboot-recovery
Advanced:  set_active, continue, oem, flashing, fetch, diag

Options:
  -s, --serial <SERIAL>  Target device serial (env: ANDROID_SERIAL)
      --json             Emit structured JSON output
      --policy <PATH>    Safety policy TOML (env: POWER_FASTBOOT_POLICY)
      --no-policy        Ignore auto-discovered .fastboot-policy.toml
  -h, --help             Show help (use `<command> --help` for details)
  -V, --version          Show version
";

#[cfg(all(feature = "guard", not(feature = "mtk-diag")))]
const TOP_HELP_TEMPLATE: &str = "\
power-fastboot {version} - Cross-platform Rust Fastboot CLI
Usage: power-fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices, status, wait, getvar, flash, boot, erase
Control:   reboot, reboot-bootloader, reboot-fastboot, reboot-recovery
Advanced:  set_active, continue, oem, flashing, fetch

Options:
  -s, --serial <SERIAL>  Target device serial (env: ANDROID_SERIAL)
      --json             Emit structured JSON output
      --policy <PATH>    Safety policy TOML (env: POWER_FASTBOOT_POLICY)
      --no-policy        Ignore auto-discovered .fastboot-policy.toml
  -h, --help             Show help (use `<command> --help` for details)
  -V, --version          Show version
";

#[cfg(all(not(feature = "guard"), feature = "mtk-diag"))]
const TOP_HELP_TEMPLATE: &str = "\
power-fastboot {version} - Cross-platform Rust Fastboot CLI
Usage: power-fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices, status, wait, getvar, flash, boot, erase
Control:   reboot, reboot-bootloader, reboot-fastboot, reboot-recovery
Advanced:  set_active, continue, oem, flashing, fetch, diag

Options:
  -s, --serial <SERIAL>  Target device serial (env: ANDROID_SERIAL)
      --json             Emit structured JSON output
  -h, --help             Show help (use `<command> --help` for details)
  -V, --version          Show version
";

#[cfg(all(not(feature = "guard"), not(feature = "mtk-diag")))]
const TOP_HELP_TEMPLATE: &str = "\
power-fastboot {version} - Cross-platform Rust Fastboot CLI
Usage: power-fastboot [OPTIONS] <COMMAND> [ARGS]

Core:      devices, status, wait, getvar, flash, boot, erase
Control:   reboot, reboot-bootloader, reboot-fastboot, reboot-recovery
Advanced:  set_active, continue, oem, flashing, fetch

Options:
  -s, --serial <SERIAL>  Target device serial (env: ANDROID_SERIAL)
      --json             Emit structured JSON output
  -h, --help             Show help (use `<command> --help` for details)
  -V, --version          Show version
";

#[derive(Debug, Parser)]
#[command(
    name = "power-fastboot",
    version,
    about = "Next-generation cross-platform Rust Fastboot CLI",
    help_template = TOP_HELP_TEMPLATE,
    propagate_version = false,
)]
pub struct Cli {
    /// Target device serial number.
    #[arg(short = 's', long = "serial", global = true, env = "ANDROID_SERIAL")]
    pub serial: Option<String>,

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
    Devices,

    /// Query device mode, active slot, download limit, and bootloader metadata.
    Status,

    /// Wait for a Fastboot device to come online and optionally check slot fallback.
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

    /// Flash a raw image to a partition.
    Flash {
        /// Target partition name (e.g. `boot_a`).
        partition: String,

        /// Path to the raw image file.
        image: PathBuf,

        /// Disable AVB verification (subject to safety policy).
        #[arg(long = "disable-verification")]
        disable_verification: bool,

        /// Disable dm-verity (subject to safety policy).
        #[arg(long = "disable-verity")]
        disable_verity: bool,
    },

    /// Download and temporarily boot a kernel or boot image.
    Boot {
        /// Path to the boot image file.
        image: PathBuf,
    },

    /// Erase a target partition.
    Erase {
        /// Target partition name.
        partition: String,
    },

    /// Reboot device into the operating system.
    Reboot,

    /// Reboot device back into the bootloader.
    #[command(name = "reboot-bootloader")]
    RebootBootloader,

    /// Reboot device into userspace fastbootd.
    #[command(name = "reboot-fastboot")]
    RebootFastboot,

    /// Reboot device into recovery mode.
    #[command(name = "reboot-recovery")]
    RebootRecovery,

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

    /// Fetch a single window from a partition (`fetch:<part>:<offset>:<size>`).
    Fetch {
        /// Partition name.
        partition: String,

        /// Destination file path.
        output: PathBuf,

        /// Byte offset (decimal or 0x-prefixed hex).
        #[arg(long = "offset", default_value = "0")]
        offset: String,

        /// Window size in bytes (decimal or 0x-prefixed hex; default 32768).
        #[arg(long = "size", default_value = "32768")]
        size: String,
    },

    /// Optional MTK forensics diagnostics (M1 skeleton; full expdb/AEE lands in M2).
    #[cfg(feature = "mtk-diag")]
    Diag {
        /// Analyze an offline raw expdb dump file.
        #[arg(long = "input")]
        input: Option<PathBuf>,

        /// Placeholder for M2 expdb erase workflow.
        #[arg(long = "erase-expdb")]
        erase_expdb: bool,
    },
}

/// Parse a decimal or `0x`-prefixed hexadecimal unsigned 64-bit integer.
pub fn parse_u64_auto(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex value `{raw}`: {e}"))
    } else {
        s.parse::<u64>()
            .map_err(|e| format!("invalid numeric value `{raw}`: {e}"))
    }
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
    }

    #[test]
    fn parse_u64_decimal_and_hex() {
        assert_eq!(parse_u64_auto("32768").unwrap(), 32768);
        assert_eq!(parse_u64_auto("0x8000").unwrap(), 32768);
        assert_eq!(parse_u64_auto("0X10").unwrap(), 16);
        assert!(parse_u64_auto("not_a_number").is_err());
    }
}
