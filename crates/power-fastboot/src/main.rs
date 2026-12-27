mod cli;
mod output;
#[cfg(feature = "guard")]
mod policy;
mod wait;

use std::fs::File;
use std::io::BufWriter;

use clap::Parser;
use pfb_proto::{FastbootClient, FetchOptions, RebootKind};
use pfb_usb::{OpenOptions, UsbTransport};
use serde::Serialize;

use crate::cli::{parse_size_bytes, Cli, Command};
use crate::output::{exit_code, print_json_err, print_json_ok, AppError};

fn command_name(cmd: &Command) -> &'static str {
    match cmd {
        Command::Devices { .. } => "devices",
        Command::Status => "status",
        Command::Wait { .. } => "wait",
        Command::Getvar { .. } => "getvar",
        Command::Flash { .. } => "flash",
        Command::Boot { .. } => "boot",
        Command::Erase { .. } => "erase",
        Command::Reboot { .. } => "reboot",
        Command::RebootBootloader { .. } => "reboot-bootloader",
        Command::RebootFastboot { .. } => "reboot-fastboot",
        Command::RebootRecovery { .. } => "reboot-recovery",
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

fn resolve_target_partitions(partition: &str, slot: Option<&str>) -> Result<Vec<String>, AppError> {
    let Some(slot_spec) = slot else {
        return Ok(vec![partition.to_string()]);
    };
    if partition.ends_with("_a") || partition.ends_with("_b") {
        return Ok(vec![partition.to_string()]);
    }
    match slot_spec.trim().to_ascii_lowercase().as_str() {
        "a" => Ok(vec![format!("{partition}_a")]),
        "b" => Ok(vec![format!("{partition}_b")]),
        "all" => Ok(vec![format!("{partition}_a"), format!("{partition}_b")]),
        "other" => Err(AppError::InvalidArgument(
            "`--slot other` requires querying current-slot; pass explicit `a` or `b` or query `status` first".into(),
        )),
        other => Err(AppError::InvalidArgument(format!(
            "invalid `--slot` value `{other}` (expected `a`, `b`, `other`, or `all`)"
        ))),
    }
}

fn parse_reboot_target(target: Option<&str>) -> Result<(RebootKind, &'static str), AppError> {
    match target.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None => Ok((RebootKind::System, "reboot")),
        Some("bootloader") => Ok((RebootKind::Bootloader, "reboot-bootloader")),
        Some("fastboot") => Ok((RebootKind::Fastboot, "reboot-fastboot")),
        Some("recovery") => Ok((RebootKind::Recovery, "reboot-recovery")),
        Some(other) => Err(AppError::InvalidArgument(format!(
            "unknown reboot target `{other}` (expected `bootloader`, `fastboot`, or `recovery`)"
        ))),
    }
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
    let slot = cli.slot.as_deref();
    let disable_verification = cli.disable_verification;
    let disable_verity = cli.disable_verity;
    let sparse_override = match cli.sparse_size.as_deref() {
        Some(raw) => Some(parse_size_bytes(raw).map_err(AppError::InvalidArgument)?),
        None => None,
    };
    let _ = (cli.wipe, cli.force);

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
        Command::Devices { long } => {
            let devices = pfb_usb::list_devices()?;
            if json {
                print_json_ok("devices", warnings, devices);
            } else if devices.is_empty() {
                println!("No Fastboot devices connected.");
            } else {
                for dev in &devices {
                    if long {
                        println!(
                            "{}\tfastboot\tvid={:04x} pid={:04x} iface={} bus={}",
                            dev.serial,
                            dev.vendor_id,
                            dev.product_id,
                            dev.interface_number,
                            dev.bus_id
                        );
                    } else {
                        println!("{}\tfastboot", dev.serial);
                    }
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

        Command::Flash { partition, image } => {
            let targets = resolve_target_partitions(&partition, slot)?;

            // Phase 1: static policy guard BEFORE touching filesystem or USB.
            #[cfg(feature = "guard")]
            for target in &targets {
                enforce_static_policy(
                    loaded_policy.as_ref(),
                    &policy::StaticOp::Flash {
                        partition: target,
                        disable_verification,
                        disable_verity,
                    },
                )?;
            }
            #[cfg(not(feature = "guard"))]
            let _ = (disable_verification, disable_verity);

            let mut file = File::open(&image)?;
            let size = file.metadata()?.len();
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

            let disable_auto_sparse = matches!(sparse_override, Some(0));
            let max_dl = match sparse_override {
                Some(0) => None,
                Some(cap) => Some(cap),
                None => client.max_download_size(),
            };

            let mut reports = Vec::new();
            for target in &targets {
                let rep =
                    client.flash_stream(target, &mut file, size, max_dl, disable_auto_sparse)?;
                reports.push(rep);
            }

            if json {
                if reports.len() == 1 {
                    print_json_ok("flash", warnings, &reports[0]);
                } else {
                    print_json_ok("flash", warnings, &reports);
                }
            } else {
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                for rep in &reports {
                    for line in &rep.info {
                        eprintln!("(bootloader) {line}");
                    }
                    println!(
                        "OKAY flashed `{}` ({} bytes, {} chunk(s){})",
                        rep.partition,
                        rep.input_bytes,
                        rep.chunks_flashed,
                        if rep.used_sparse { ", sparse" } else { "" }
                    );
                }
            }
            Ok(exit_code::OK)
        }

        Command::Boot { image, erase_expdb } => {
            let mut file = File::open(&image)?;
            let size = file.metadata()?.len();

            #[cfg(feature = "guard")]
            let should_erase_expdb = erase_expdb
                || loaded_policy
                    .as_ref()
                    .is_some_and(|lp| lp.policy.erase_expdb_before_boot);
            #[cfg(not(feature = "guard"))]
            let should_erase_expdb = erase_expdb;

            #[cfg(feature = "guard")]
            if should_erase_expdb {
                enforce_static_policy(
                    loaded_policy.as_ref(),
                    &policy::StaticOp::Erase { partition: "expdb" },
                )?;
            }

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

            if should_erase_expdb {
                client.erase("expdb")?;
            }

            let resp = client.boot_reader(&mut file, size)?;
            emit_command_response("boot", json, warnings, &resp);
            Ok(exit_code::OK)
        }

        Command::Erase { partition } => {
            let targets = resolve_target_partitions(&partition, slot)?;

            // Phase 1: static policy guard BEFORE touching USB.
            #[cfg(feature = "guard")]
            for target in &targets {
                enforce_static_policy(
                    loaded_policy.as_ref(),
                    &policy::StaticOp::Erase { partition: target },
                )?;
            }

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

            let mut last_resp = pfb_proto::CommandResponse::default();
            for target in &targets {
                last_resp = client.erase(target)?;
            }
            emit_command_response("erase", json, warnings, &last_resp);
            Ok(exit_code::OK)
        }

        Command::Reboot {
            target,
            erase_expdb,
        } => {
            let (kind, name) = parse_reboot_target(target.as_deref())?;
            run_reboot(
                serial,
                kind,
                name,
                erase_expdb,
                #[cfg(feature = "guard")]
                loaded_policy.as_ref(),
                json,
                warnings,
            )
        }
        Command::RebootBootloader { erase_expdb } => run_reboot(
            serial,
            RebootKind::Bootloader,
            "reboot-bootloader",
            erase_expdb,
            #[cfg(feature = "guard")]
            loaded_policy.as_ref(),
            json,
            warnings,
        ),
        Command::RebootFastboot { erase_expdb } => run_reboot(
            serial,
            RebootKind::Fastboot,
            "reboot-fastboot",
            erase_expdb,
            #[cfg(feature = "guard")]
            loaded_policy.as_ref(),
            json,
            warnings,
        ),
        Command::RebootRecovery { erase_expdb } => run_reboot(
            serial,
            RebootKind::Recovery,
            "reboot-recovery",
            erase_expdb,
            #[cfg(feature = "guard")]
            loaded_policy.as_ref(),
            json,
            warnings,
        ),

        Command::SetActive { slot: target_slot } => {
            let mut client = open_client(serial)?;
            let resp = client.set_active(&target_slot)?;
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
            chunk_size,
            offset,
            size,
        } => {
            let offset_u64 = parse_size_bytes(&offset).map_err(AppError::InvalidArgument)?;
            let chunk_u64 = parse_size_bytes(&chunk_size).map_err(AppError::InvalidArgument)?;
            let chunk_u32 = u32::try_from(chunk_u64).map_err(|_| {
                AppError::InvalidArgument(format!("chunk-size `{chunk_size}` exceeds u32"))
            })?;
            let size_opt = match size.as_deref() {
                Some(raw) => Some(parse_size_bytes(raw).map_err(AppError::InvalidArgument)?),
                None => None,
            };

            let mut client = open_client(serial)?;
            let out_file = File::create(&out_path)?;
            let mut writer = BufWriter::new(out_file);
            let report = client.fetch_windowed(
                &partition,
                &mut writer,
                &FetchOptions {
                    offset: offset_u64,
                    size: size_opt,
                    chunk_size: chunk_u32,
                },
            )?;

            if json {
                #[derive(Serialize)]
                struct FetchOut {
                    #[serde(flatten)]
                    report: pfb_proto::FetchReport,
                    output: String,
                }
                print_json_ok(
                    "fetch",
                    warnings,
                    FetchOut {
                        report,
                        output: out_path.display().to_string(),
                    },
                );
            } else {
                println!(
                    "Fetched {} bytes from `{}` (offset 0x{:x}, {} chunk(s) @ {} B, {} ms) -> {}",
                    report.bytes_fetched,
                    report.partition,
                    report.offset,
                    report.chunks,
                    report.chunk_size,
                    report.elapsed_ms,
                    out_path.display()
                );
            }
            Ok(exit_code::OK)
        }

        #[cfg(feature = "mtk-diag")]
        Command::Diag {
            file,
            offset,
            size,
            chunk_size,
            save,
        } => {
            let (raw, dev_serial, dev_mode) = if let Some(path) = file {
                (std::fs::read(&path)?, None, None)
            } else {
                let chunk_u64 = parse_size_bytes(&chunk_size).map_err(AppError::InvalidArgument)?;
                let chunk_u32 = u32::try_from(chunk_u64).map_err(|_| {
                    AppError::InvalidArgument(format!("chunk-size `{chunk_size}` exceeds u32"))
                })?;

                let mut client = open_client(serial)?;
                let usb_serial = client.transport().info().serial.clone();
                let st = client.status(Some(&usb_serial), &marker_refs).ok();
                let mode_str = st.as_ref().map(|s| s.mode.to_string());

                let (fetch_off, fetch_sz) = match (offset.as_deref(), size.as_deref()) {
                    (Some(o), Some(s)) => (
                        parse_size_bytes(o).map_err(AppError::InvalidArgument)?,
                        Some(parse_size_bytes(s).map_err(AppError::InvalidArgument)?),
                    ),
                    (Some(o), None) => (
                        parse_size_bytes(o).map_err(AppError::InvalidArgument)?,
                        Some(pfb_diag::DEFAULT_EXPDB_TAIL_SIZE),
                    ),
                    (None, Some(s)) => (
                        0,
                        Some(parse_size_bytes(s).map_err(AppError::InvalidArgument)?),
                    ),
                    (None, None) => {
                        let part_sz = client.partition_size("expdb").ok();
                        if part_sz.is_some_and(|sz| {
                            sz >= pfb_diag::DEFAULT_EXPDB_TAIL_OFFSET
                                + pfb_diag::DEFAULT_EXPDB_TAIL_SIZE
                        }) {
                            (
                                pfb_diag::DEFAULT_EXPDB_TAIL_OFFSET,
                                Some(pfb_diag::DEFAULT_EXPDB_TAIL_SIZE),
                            )
                        } else {
                            (0, part_sz.or(Some(pfb_diag::DEFAULT_EXPDB_TAIL_SIZE)))
                        }
                    }
                };

                let mut buf = Vec::new();
                client.fetch_windowed(
                    "expdb",
                    &mut buf,
                    &FetchOptions {
                        offset: fetch_off,
                        size: fetch_sz,
                        chunk_size: chunk_u32,
                    },
                )?;
                if let Some(save_path) = save {
                    std::fs::write(&save_path, &buf)?;
                }
                (buf, Some(usb_serial), mode_str)
            };

            let mut report = pfb_diag::analyze_expdb(&raw);
            report.device_serial = dev_serial;
            report.mode = dev_mode;

            if json {
                print_json_ok("diag", warnings, &report);
            } else {
                println!(
                    "expdb diag: {} bytes | header={} | wrapped={} | boots={} | write_stopped={} | healthy={}",
                    report.ring_status.total_bytes,
                    report.ring_status.has_mtk_header,
                    report.ring_status.wrapped,
                    report.boot_segments.len(),
                    report.ring_status.write_stopped,
                    report.healthy
                );
                for fp in &report.fingerprints {
                    println!("  [{:?}] {} - {}", fp.severity, fp.code, fp.title);
                    println!("    hint: {}", fp.hint);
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
    erase_expdb: bool,
    #[cfg(feature = "guard")] loaded_policy: Option<&policy::LoadedPolicy>,
    json: bool,
    warnings: Vec<String>,
) -> Result<i32, AppError> {
    #[cfg(feature = "guard")]
    if erase_expdb {
        enforce_static_policy(
            loaded_policy,
            &policy::StaticOp::Erase { partition: "expdb" },
        )?;
    }

    let mut client = open_client(serial)?;
    if erase_expdb {
        client.erase("expdb")?;
    }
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
    fn resolves_slot_targets_and_reboot_modes() {
        assert_eq!(
            resolve_target_partitions("boot_a", None).unwrap(),
            vec!["boot_a"]
        );
        assert_eq!(
            resolve_target_partitions("boot", Some("a")).unwrap(),
            vec!["boot_a"]
        );
        assert_eq!(
            resolve_target_partitions("boot", Some("all")).unwrap(),
            vec!["boot_a", "boot_b"]
        );
        assert_eq!(
            resolve_target_partitions("boot_a", Some("b")).unwrap(),
            vec!["boot_a"]
        );

        assert_eq!(parse_reboot_target(None).unwrap().0, RebootKind::System);
        assert_eq!(
            parse_reboot_target(Some("bootloader")).unwrap().0,
            RebootKind::Bootloader
        );
        assert_eq!(
            parse_reboot_target(Some("fastboot")).unwrap().0,
            RebootKind::Fastboot
        );
        assert_eq!(
            parse_reboot_target(Some("recovery")).unwrap().0,
            RebootKind::Recovery
        );
        assert!(parse_reboot_target(Some("invalid")).is_err());

        // Exercise tempfile across all feature sets
        let tmp = tempfile::tempdir().unwrap();
        assert!(tmp.path().is_dir());
    }
}
