# Power Fastboot (`power-fastboot`)

A next-generation, cross-platform Rust Fastboot CLI and protocol library designed for speed, reliability, automation, and AI-agent friendliness.

- **Universal core, zero device lock-in**: Runs out of the box as a drop-in superset of official `fastboot` on any Android, MediaTek, Qualcomm, U-Boot, or UEFI Fastboot device.
- **Pure-Rust USB (`nusb 0.2`)**: Native WinUSB / Linux `usbfs` / macOS IOKit without external `libusb` DLLs, with Windows WinUSB consecutive-command handle-race mitigation (read-only `getvar:version` pipeline probe + linear-backoff reopen).
- **Pluggable safety guardrails (`guard` feature)**: Optional declarative `.fastboot-policy.toml` rules (protected partitions, forbidden flags, mode-aware `fastbootd` warnings, bootloader-only command guards). Zero restrictions when no policy is loaded, and completely removable at compile time with `--no-default-features`.
- **Event-driven `wait` with slot-fallback detection**: Default `258s` timeout with `--expect-slot <a|b>` reporting `SLOT_FALLBACK` (exit code `3`).
- **AI & automation first**: Compact `<= 15`-line top-level `--help` with progressive disclosure, global `--json` output, and deterministic exit codes.

## Workspace Layout

| Crate | Role |
|---|---|
| `crates/pfb-proto` | Pure Fastboot wire protocol (`OKAY`/`FAIL`/`INFO`/`TEXT`/`DATA`), `Transport` trait, `DeviceMode` classifier, `MockTransport` |
| `crates/pfb-usb` | Cross-platform USB discovery (`0xFF/0x42/0x03`) and Bulk IN/OUT transport via `nusb 0.2` |
| `crates/pfb-diag` | Optional diagnostics/forensics engine (M1 skeleton; M2 `expdb` ring & AEE fault fingerprints) |
| `crates/power-fastboot` | CLI binary (`power-fastboot`) with optional `guard` and `mtk-diag` Cargo features |

## Quick Start

```bash
# Build with default features (includes optional `guard` policy engine)
cargo build --release

# Build minimal universal Fastboot without policy or diag features
cargo build --release --no-default-features

# Build with all optional features (`guard` + `mtk-diag`)
cargo build --release --all-features
```

### Common Commands

```bash
# List connected Fastboot devices
power-fastboot devices
power-fastboot devices --json

# Inspect strongly-typed DeviceMode, slot, download limit, and bootloader info
power-fastboot status
power-fastboot status --json

# Wait for device online (default 258s timeout) and verify active slot
power-fastboot wait --timeout 258 --expect-slot a --json

# Read bootloader variables
power-fastboot getvar product
power-fastboot getvar all --json

# Standard AOSP-compatible commands
power-fastboot flash boot_a boot.img
power-fastboot boot boot.img
power-fastboot erase userdata
power-fastboot set_active a
power-fastboot oem device-info
power-fastboot flashing get_unlock_ability
power-fastboot reboot-bootloader
```

## Optional Safety Policy (`guard`)

When built with the `guard` feature (enabled by default), `power-fastboot` resolves a TOML policy in this order:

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

## Roadmap

- **M1 (Current)**: 4-crate workspace, `pfb-proto` + `pfb-usb` (`nusb 0.2` + WinUSB probe/retry), core CLI, `status`, `258s` `wait` + `SLOT_FALLBACK`, optional `guard` policy engine, `pfb-diag` skeleton, dual-platform CI.
- **M2**: Native 32 KiB windowed `fetch`, `pfb-diag` 2 MiB `expdb` ring parser / 10-boot write-stop detector / AEE fault fingerprint library, `--erase-expdb`.
- **M3**: Native Android Sparse image splitting (`android-sparse-image`), custom bootloader handshake extensions, multi-platform release binaries.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
