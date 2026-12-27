mod cli;
mod output;
#[cfg(feature = "guard")]
mod policy;
mod wait;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use clap::Parser;
use pfb_proto::{is_android_sparse, FastbootClient, ProtoError, RebootKind, ANDROID_SPARSE_MAGIC};
use pfb_usb::{OpenOptions, UsbTransport};
use serde::Serialize;

use crate::cli::{parse_u64_auto, Cli, Command};
use crate::output::{exit_code, print_json_err, print_json_ok, AppError};

fn command_name(cmd: &Command) -> &'static str {
    match cmd {
        Command::Devices => "devices",
        Command::Status => "status",
        Command::Wait { .. } => "wait",
        Command::Getvar { .. } => "getvar",
        Command::Flash { .. } => "flash",
        Command::Boot { .. } => "boot",
        Command::Erase { .. } => "erase",
        Command::Reboot => "reboot",
        Command::RebootBootloader => "reboot-bootloader",
        Command::RebootFastboot => "reboot-fastboot",
        Command::RebootRecovery => "reboot-recovery",
        Command::SetActive { .. } => "set_active",
        Command::Continue => "continue",
        Command::Oem { .. } => "oem",
        Command::Flashing { .. } => "flashing",
        Command::Fetch { .. } => "fetch",
        #[cfg(feature = "mtk-diag")]
        Command::Diag { .. } => "diag",
    }
}

fn open_client(serial: Option<&str>) -> Result<FastbootClient<UsbTransport>, AppError> {
    let opts = OpenOptions {
        serial: serial.map(ToString::to_string),
        ..OpenOptions::default()
    };
    let transport = UsbTransport::open(&opts)?;
    Ok(FastbootClient::new(transport))
}

#[cfg(feature = "guard")]
fn enforce_static_policy(
    loaded: Option<&policy::LoadedPolicy>,
    op: &policy::StaticOp<'_>,
) -> Result<(), AppError> {
    if let Some(lp) = loaded {
        if let policy::PolicyDecision::Deny { rule, reason } = lp.policy.check_static(op) {
            return Err(AppError::PolicyBlocked {
                rule,
                reason: format!("{reason} (policy: {})", lp.origin.path().display()),
            });
        }
    }
    Ok(())
}

#[cfg(feature = "guard")]
fn enforce_runtime_policy(
    loaded: Option<&policy::LoadedPolicy>,
    client: &mut FastbootClient<UsbTransport>,
    op: &policy::RuntimeOp<'_>,
    warnings: &mut Vec<String>,
) -> Result<(), AppError> {
    let Some(lp) = loaded else {
        return Ok(());
    };

    let needs_mode = !lp.policy.bootloader_only_commands.is_empty()
        || (op.is_flash && lp.policy.fastbootd_normal_flash != policy::FastbootdFlashAction::Allow);
    if !needs_mode {
        return Ok(());
    }

    let usb_serial = client.transport().info().serial.clone();
    let markers = lp.policy.custom_markers();
    let status = client.status(Some(&usb_serial), &markers)?;
    match lp.policy.check_runtime(op, status.mode) {
        policy::PolicyDecision::Allow => Ok(()),
        policy::PolicyDecision::Warn(msg) => {
            warnings.push(msg);
            Ok(())
        }
        policy::PolicyDecision::Deny { rule, reason } => Err(AppError::PolicyBlocked {
            rule,
            reason: format!("{reason} (policy: {})", lp.origin.path().display()),
        }),
    }
}

fn precheck_raw_image_file(path: &Path) -> Result<(File, u64), AppError> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut header = [0u8; 4];
    let n = file.read(&mut header)?;
    if n >= 4 && is_android_sparse(&header) {
        return Err(AppError::Proto(ProtoError::SparseImageUnsupported {
            magic: ANDROID_SPARSE_MAGIC,
        }));
    }
    // Re-open or rewind to byte 0 before streaming.
    let file = File::open(path)?;
    Ok((file, size))
}

#[derive(Serialize)]
struct WaitJsonEnvelope<'a> {
    ok: bool,
    command: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    event: &'static str,
    slot_fallback: bool,
    expected_slot: Option<&'a str>,
    actual_slot: Option<&'a str>,
    elapsed_ms: u64,
    data: &'a pfb_proto::DeviceStatus,
}

fn run(cli: Cli) -> i32 {
    let cmd_name = command_name(&cli.command);
    let json = cli.json;

    match execute(cli) {
        Ok(code) => code,
        Err(err) => {
            if json {
                print_json_err(cmd_name, &err);
            } else {
                eprintln!("error [{}]: {err}", err.error_code());
            }
            err.exit_code()
        }
    }
}

fn execute(cli: Cli) -> Result<i32, AppError> {
    let json = cli.json;
    let serial = cli.serial.as_deref();

    #[cfg(feature = "guard")]
    let loaded_policy = {
        let cwd = std::env::current_dir()?;
        policy::resolve_policy(cli.policy.as_deref(), cli.no_policy, &cwd)?
    };

    #[cfg(feature = "guard")]
    let custom_markers: Vec<String> = loaded_policy
        .as_ref()
        .map(|lp| lp.policy.custom_bootloader_markers.clone())
        .unwrap_or_default();
    #[cfg(not(feature = "guard"))]
    let custom_markers: Vec<String> = Vec::new();
    let marker_refs: Vec<&str> = custom_markers.iter().map(String::as_str).collect();

    #[cfg_attr(not(feature = "guard"), allow(unused_mut))]
    let mut warnings: Vec<String> = Vec::new();

    match cli.command {
        Command::Devices => {
            let devices = pfb_usb::list_devices()?;
            if json {
                print_json_ok("devices", warnings, devices);
            } else if devices.is_empty() {
                println!("No Fastboot devices connected.");
            } else {
                for dev in &devices {
                    println!(
                        "{}\tfastboot\tvid={:04x} pid={:04x} iface={}",
                        dev.serial, dev.vendor_id, dev.product_id, dev.interface_number
                    );
                }
            }
            Ok(exit_code::OK)
        }

        Command::Status => {
            let mut client = open_client(serial)?;
            let usb_serial = client.transport().info().serial.clone();
            let status = client.status(Some(&usb_serial), &marker_refs)?;
            if json {
                print_json_ok("status", warnings, status);
            } else {
                println!("mode:              {}", status.mode);
                println!(
                    "serial:            {}",
                    status.serial.as_deref().unwrap_or("-")
                );
                println!(
                    "product:           {}",
                    status.product.as_deref().unwrap_or("-")
                );
                println!(
                    "current_slot:      {}",
                    status.current_slot.as_deref().unwrap_or("-")
                );
                println!(
                    "max_download_size: {}",
                    status.max_download_size_raw.as_deref().unwrap_or("-")
                );
                println!(
                    "is_userspace:      {}",
                    status
                        .is_userspace
                        .map(|b| if b { "yes" } else { "no" })
                        .unwrap_or("-")
                );
                if let Some(ref bl) = status.version_bootloader {
                    println!("bootloader:        {bl}");
                }
            }
            Ok(exit_code::OK)
        }

        Command::Wait {
            timeout,
            poll_ms,
            expect_slot,
        } => {
            let outcome = wait::wait_for_device(
                serial,
                timeout,
                poll_ms,
                expect_slot.as_deref(),
                &marker_refs,
            )?;

            if json {
                let env = WaitJsonEnvelope {
                    ok: !outcome.slot_fallback,
                    command: "wait",
                    error_code: if outcome.slot_fallback {
                        Some("SLOT_FALLBACK")
                    } else {
                        None
                    },
                    event: outcome.event,
                    slot_fallback: outcome.slot_fallback,
                    expected_slot: outcome.expected_slot.as_deref(),
                    actual_slot: outcome.actual_slot.as_deref(),
                    elapsed_ms: outcome.elapsed_ms,
                    data: &outcome.status,
                };
                if let Ok(s) = serde_json::to_string_pretty(&env) {
                    println!("{s}");
                }
            } else if outcome.slot_fallback {
                eprintln!(
                    "SLOT_FALLBACK: expected slot `{}`, device `{}` online on slot `{}` (mode: {}, {} ms)",
                    outcome.expected_slot.as_deref().unwrap_or("-"),
                    outcome.status.serial.as_deref().unwrap_or("-"),
                    outcome.actual_slot.as_deref().unwrap_or("-"),
                    outcome.status.mode,
                    outcome.elapsed_ms
                );
            } else {
                println!(
                    "DEVICE_ONLINE: serial={} mode={} slot={} ({} ms)",
                    outcome.status.serial.as_deref().unwrap_or("-"),
                    outcome.status.mode,
                    outcome.actual_slot.as_deref().unwrap_or("-"),
                    outcome.elapsed_ms
                );
            }

            if outcome.slot_fallback {
                Ok(exit_code::SLOT_FALLBACK)
            } else {
                Ok(exit_code::OK)
            }
        }

        Command::Getvar { name } => {
            let mut client = open_client(serial)?;
            if name.eq_ignore_ascii_case("all") {
                let (vars, resp) = client.getvar_all()?;
                if json {
                    #[derive(Serialize)]
                    struct AllVars {
                        vars: std::collections::BTreeMap<String, String>,
                        message: String,
                    }
                    print_json_ok(
                        "getvar",
                        warnings,
                        AllVars {
                            vars,
                            message: resp.message,
                        },
                    );
                } else {
                    for (k, v) in &vars {
                        println!("{k}: {v}");
                    }
                    if !resp.message.is_empty() {
                        println!("all: {}", resp.message);
                    }
                }
            } else {
                let value = client.getvar(&name)?;
                if json {
                    #[derive(Serialize)]
                    struct SingleVar {
                        name: String,
                        value: String,
                    }
                    print_json_ok("getvar", warnings, SingleVar { name, value });
                } else {
                    println!("{name}: {value}");
                }
            }
            Ok(exit_code::OK)
        }

        Command::Flash {
            partition,
            image,
            disable_verification,
            disable_verity,
        } => {
            // Phase 1: static policy guard BEFORE touching filesystem or USB.
            #[cfg(feature = "guard")]
            enforce_static_policy(
                loaded_policy.as_ref(),
                &policy::StaticOp::Flash {
                    partition: &partition,
                    disable_verification,
                    disable_verity,
                },
            )?;
            #[cfg(not(feature = "guard"))]
            let _ = (disable_verification, disable_verity);

            let (mut file, size) = precheck_raw_image_file(&image)?;
            let mut client = open_client(serial)?;

            // Phase 2: mode-aware policy guard after reading DeviceMode.
            #[cfg(feature = "guard")]
            enforce_runtime_policy(
                loaded_policy.as_ref(),
                &mut client,
                &policy::RuntimeOp {
                    command: "flash",
                    is_flash: true,
                },
                &mut warnings,
            )?;

            let resp = client.flash_reader(&partition, &mut file, size)?;
            emit_command_response("flash", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Boot { image } => {
            let mut file = File::open(&image)?;
            let size = file.metadata()?.len();
            let mut client = open_client(serial)?;

            #[cfg(feature = "guard")]
            enforce_runtime_policy(
                loaded_policy.as_ref(),
                &mut client,
                &policy::RuntimeOp {
                    command: "boot",
                    is_flash: false,
                },
                &mut warnings,
            )?;

            let resp = client.boot_reader(&mut file, size)?;
            emit_command_response("boot", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Erase { partition } => {
            // Phase 1: static policy guard BEFORE touching USB.
            #[cfg(feature = "guard")]
            enforce_static_policy(
                loaded_policy.as_ref(),
                &policy::StaticOp::Erase {
                    partition: &partition,
                },
            )?;

            let mut client = open_client(serial)?;

            #[cfg(feature = "guard")]
            enforce_runtime_policy(
                loaded_policy.as_ref(),
                &mut client,
                &policy::RuntimeOp {
                    command: "erase",
                    is_flash: false,
                },
                &mut warnings,
            )?;

            let resp = client.erase(&partition)?;
            emit_command_response("erase", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Reboot => run_reboot(serial, RebootKind::System, "reboot", json, warnings),
        Command::RebootBootloader => run_reboot(
            serial,
            RebootKind::Bootloader,
            "reboot-bootloader",
            json,
            warnings,
        ),
        Command::RebootFastboot => run_reboot(
            serial,
            RebootKind::Fastboot,
            "reboot-fastboot",
            json,
            warnings,
        ),
        Command::RebootRecovery => run_reboot(
            serial,
            RebootKind::Recovery,
            "reboot-recovery",
            json,
            warnings,
        ),

        Command::SetActive { slot } => {
            let mut client = open_client(serial)?;
            let resp = client.set_active(&slot)?;
            emit_command_response("set_active", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Continue => {
            let mut client = open_client(serial)?;
            let resp = client.continue_boot()?;
            emit_command_response("continue", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Oem { args } => {
            let mut client = open_client(serial)?;
            #[cfg(feature = "guard")]
            enforce_runtime_policy(
                loaded_policy.as_ref(),
                &mut client,
                &policy::RuntimeOp {
                    command: "oem",
                    is_flash: false,
                },
                &mut warnings,
            )?;
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let resp = client.oem(&arg_refs)?;
            emit_command_response("oem", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Flashing { args } => {
            let mut client = open_client(serial)?;
            #[cfg(feature = "guard")]
            enforce_runtime_policy(
                loaded_policy.as_ref(),
                &mut client,
                &policy::RuntimeOp {
                    command: "flashing",
                    is_flash: false,
                },
                &mut warnings,
            )?;
            let op = args.join(" ");
            let resp = client.flashing(&op)?;
            emit_command_response("flashing", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Fetch {
            partition,
            output: out_path,
            offset,
            size,
        } => {
            let offset_u64 = parse_u64_auto(&offset).map_err(AppError::InvalidArgument)?;
            let size_u64 = parse_u64_auto(&size).map_err(AppError::InvalidArgument)?;
            let size_u32 = u32::try_from(size_u64).map_err(|_| {
                AppError::InvalidArgument(format!("fetch size `{size}` exceeds u32"))
            })?;

            let mut client = open_client(serial)?;
            let (bytes, resp) = client.fetch_chunk(&partition, offset_u64, size_u32)?;
            std::fs::write(&out_path, &bytes)?;

            if json {
                #[derive(Serialize)]
                struct FetchOut {
                    partition: String,
                    offset: u64,
                    bytes_written: usize,
                    output: String,
                    info: Vec<String>,
                }
                print_json_ok(
                    "fetch",
                    warnings,
                    FetchOut {
                        partition,
                        offset: offset_u64,
                        bytes_written: bytes.len(),
                        output: out_path.display().to_string(),
                        info: resp.info,
                    },
                );
            } else {
                println!(
                    "Fetched {} bytes from `{}` (offset 0x{:x}) to {}",
                    bytes.len(),
                    partition,
                    offset_u64,
                    out_path.display()
                );
            }
            Ok(exit_code::OK)
        }

        #[cfg(feature = "mtk-diag")]
        Command::Diag { input, erase_expdb } => {
            if erase_expdb {
                return Err(AppError::InvalidArgument(
                    "`diag --erase-expdb` is scheduled for M2 alongside live expdb fetching".into(),
                ));
            }
            let raw = match input {
                Some(path) => std::fs::read(&path)?,
                None => Vec::new(),
            };
            let report = pfb_diag::analyze_expdb_stub(&raw);
            if json {
                print_json_ok("diag", warnings, report);
            } else {
                println!(
                    "diag (M1 skeleton): inspected {} bytes; fingerprints={}",
                    report
                        .ring_status
                        .as_ref()
                        .map(|r| r.total_bytes)
                        .unwrap_or(0),
                    report.fingerprints.len()
                );
                for note in &report.notes {
                    println!("note: {note}");
                }
            }
            Ok(exit_code::OK)
        }
    }
}

fn run_reboot(
    serial: Option<&str>,
    kind: RebootKind,
    cmd_name: &'static str,
    json: bool,
    warnings: Vec<String>,
) -> Result<i32, AppError> {
    let mut client = open_client(serial)?;
    let res = client.reboot(kind)?;
    if json {
        print_json_ok(cmd_name, warnings, res);
    } else {
        for line in &res.info {
            eprintln!("(bootloader) {line}");
        }
        if res.acknowledged {
            println!("OKAY ({})", res.command);
        } else {
            println!("OKAY ({}: device rebooted)", res.command);
        }
    }
    Ok(exit_code::OK)
}

fn emit_command_response(
    cmd: &'static str,
    json: bool,
    warnings: Vec<String>,
    resp: &pfb_proto::CommandResponse,
) {
    if json {
        print_json_ok(cmd, warnings, resp);
    } else {
        for w in &warnings {
            eprintln!("warning: {w}");
        }
        for line in &resp.info {
            eprintln!("(bootloader) {line}");
        }
        for line in &resp.text {
            println!("{line}");
        }
        if resp.message.is_empty() {
            println!("OKAY");
        } else {
            println!("OKAY {}", resp.message);
        }
    }
}

fn main() {
    let cli = Cli::parse();
    std::process::exit(run(cli));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precheck_rejects_sparse_and_accepts_raw_file() {
        let dir = tempfile::tempdir().unwrap();

        let sparse_path = dir.path().join("sparse.img");
        let mut sparse_bytes = ANDROID_SPARSE_MAGIC.to_le_bytes().to_vec();
        sparse_bytes.extend_from_slice(&[0u8; 32]);
        std::fs::write(&sparse_path, &sparse_bytes).unwrap();
        let err = precheck_raw_image_file(&sparse_path).unwrap_err();
        assert_eq!(err.error_code(), "SPARSE_UNSUPPORTED");

        let raw_path = dir.path().join("raw.img");
        std::fs::write(&raw_path, b"RAWIMAGE12345678").unwrap();
        let (_, size) = precheck_raw_image_file(&raw_path).unwrap();
        assert_eq!(size, 16);
    }
}
