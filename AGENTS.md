# AGENTS.md — Power Fastboot

Guidelines for human contributors and AI coding agents working on `power-fastboot`.

## Architecture & Boundaries

- Keep `crates/pfb-proto` 100% pure Rust and transport-agnostic (zero USB or CLI dependencies). All wire protocol behavior must have deterministic unit tests via `pfb_proto::mock::MockTransport`.
- Keep `crates/pfb-usb` focused on `nusb 0.2` discovery, Bulk IN/OUT framing (remember: `nusb` requires Bulk IN `requested_len` to be a nonzero multiple of `max_packet_size`), and WinUSB reopen/probe resilience.
- Keep `crates/power-fastboot` device-agnostic by default. Never hardcode device models, real serial numbers, or vendor-specific partition blocks in core code. Device-specific rules belong strictly in external `.fastboot-policy.toml` files under the optional `guard` feature.
- Preserve strict feature-flag hygiene: `--no-default-features`, default (`guard`), and `--all-features` (`guard` + `mtk-diag`) must all pass `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`.
- Keep top-level `power-fastboot --help` at **<= 15 lines** (enforced by unit test `cli::tests::top_level_help_is_at_most_15_lines`).

## Wire Protocol Invariants (AOSP)

- `oem <args>` uses space separation (`oem arg1 arg2`), never `oem:`.
- `flashing <op>` is sent directly (`flashing unlock`), never prefixed with `oem`.
- Reboot commands (`reboot`, `reboot-bootloader`, `reboot-fastboot`, `reboot-recovery`) fail on `FAIL`, and succeed on `OKAY` or post-send USB disconnect / read timeout.
- Raw `flash` rejects Android Sparse magic `0xED26FF3A` before transmitting any USB packets (native sparse splitting is scheduled for M3).

## Public Repository Hygiene

- Never commit real device serial numbers, local machine user paths, credentials, or private project data.
- Use synthetic identifiers (e.g. `TESTSERIAL00001`, `generic_arm64`) in all unit tests and fixtures.

## Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --no-default-features -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --workspace --no-default-features
cargo test --workspace --all-features
```
