# Power Fastboot (`fastboot`)

A next-generation, cross-platform Rust drop-in replacement for `fastboot` designed for speed, reliability, automation, and AI-agent friendliness.

- **100% drop-in `fastboot` binary**: Compiles directly to `fastboot` (`fastboot.exe` on Windows) so existing scripts, Makefiles, and workflows work unchanged.
- **Universal core, zero device lock-in**: Works out of the box on any Android, MediaTek, Qualcomm, U-Boot, or UEFI Fastboot device.
- **Pure-Rust USB (`nusb 0.2`)**: Native WinUSB / Linux `usbfs` / macOS IOKit without external `libusb` DLLs, with Windows WinUSB consecutive-command handle-race mitigation (read-only `getvar:version` pipeline probe + linear-backoff reopen).
- **Native Android Sparse splitting & auto-sparsing**: Automatically splits oversized Android Sparse images (`0xED26FF3A`) and auto-encodes large raw images into sparse chunks respecting `max-download-size` (or `-S <size>`, disable with `-S 0`).
- **Windowed `fetch` & `mtk-diag` forensics**: Streams partition reads in bounded windows (default `32 KiB`, auto-negotiating AOSP/MTK wire formats) and decodes MediaTek `expdb` 2 MiB `PL_LOG_STORE` wraparound rings, 10-boot write-stop detection, and structured AEE/kernel fault fingerprints.
- **Pluggable safety guardrails (`guard` feature)**: Optional declarative `.fastboot-policy.toml` rules (protected partitions, forbidden flags, mode-aware `fastbootd` warnings, bootloader-only command guards). Zero restrictions when no policy is loaded, and removable at compile time with `--no-default-features`.
- **Passive-enumeration `wait` with slot-fallback detection**: Default `258s` timeout using passive USB enumeration while offline (safe alongside other USB tools), with `--expect-slot <a|b>` reporting `SLOT_FALLBACK` (exit code `3`).
- **AI & automation first**: Compact `<= 15`-line top-level `fastboot --help`, global `--json` output, and deterministic exit codes.

## Workspace Layout

| Crate | Role |
|---|---|
| `crates/pfb-proto` | Pure Fastboot wire protocol (`OKAY`/`FAIL`/`INFO`/`TEXT`/`DATA`), native Android Sparse splitter/encoder, windowed `fetch`, `Transport` trait, `DeviceMode` classifier, `MockTransport` |
| `crates/pfb-usb` | Cross-platform USB discovery (`0xFF/0x42/0x03`) and Bulk IN/OUT transport via `nusb 0.2` |
| `crates/pfb-diag` | Pure-Rust MediaTek `expdb` (`PL_LOG_STORE` ring) & AEE fault fingerprint diagnostics engine |
| `crates/power-fastboot` | Drop-in `fastboot` CLI binary with optional `guard` and `mtk-diag` Cargo features (both enabled by default) |

## Quick Start

```bash
# Build drop-in `fastboot` binary with default features (`guard` + `mtk-diag`)
cargo build --release -p power-fastboot

# Build minimal universal `fastboot` without policy or diag features
cargo build --release -p power-fastboot --no-default-features

# Build with a single optional feature
cargo build --release -p power-fastboot --no-default-features --features guard
cargo build --release -p power-fastboot --no-default-features --features mtk-diag
```

### Common Commands

```bash
# List connected Fastboot devices
fastboot devices
fastboot devices -l
fastboot devices --json

# Inspect strongly-typed DeviceMode, slot, download limit, and bootloader info
fastboot status
fastboot status --json

# Wait for device online (default 258s timeout, passive USB enumeration while absent)
fastboot wait --timeout 258 --expect-slot a --json

# Read bootloader variables
fastboot getvar product
fastboot getvar all --json

# Standard AOSP-compatible commands (supports -s, --slot, -S, -w, --force, --disable-verity, --disable-verification)
fastboot flash boot_a boot.img
fastboot --slot a flash boot boot.img
fastboot -S 128M flash super super.img
fastboot boot boot.img --erase-expdb
fastboot erase userdata
fastboot set_active a
fastboot oem device-info
fastboot flashing get_unlock_ability
fastboot reboot bootloader
fastboot reboot-bootloader

# Windowed partition fetch (default 32 KiB chunks) and expdb diagnostics
fastboot fetch expdb expdb.bin --chunk-size 32K --json
fastboot diag --json
fastboot diag --file expdb.bin --json
```

## Optional Safety Policy (`guard`)

When built with the `guard` feature (enabled by default), `fastboot` resolves a TOML policy in this order:

1. `--no-policy` flag -> disables policy enforcement completely.
2. `--policy <path>` CLI option.
3. `POWER_FASTBOOT_POLICY` environment variable.
4. Auto-discovery walking upward from the current directory for `.fastboot-policy.toml`.
5. If none is found -> **no restrictions are applied**.

See [`examples/policy-lk-forge.toml`](examples/policy-lk-forge.toml) for a sample policy protecting `lk_b` / `preloader`, forbidding `--disable-verification`, warning on `fastbootd` normal flashes, and restricting `boot` / `oem` to bootloader mode.

Static rules (`protected_partitions`, `forbid_flags`) are evaluated **before any USB device is opened or any packet is transmitted**.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Protocol, USB, I/O, or argument error |
| `2` | Blocked by active safety policy (`POLICY_BLOCKED`) |
| `3` | Active slot mismatch during `wait --expect-slot` (`SLOT_FALLBACK`) |
| `4` | `wait` timed out (`WAIT_TIMEOUT`) |

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
