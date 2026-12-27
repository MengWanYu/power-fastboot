use std::path::{Path, PathBuf};

use pfb_proto::DeviceMode;
use serde::{Deserialize, Serialize};

use crate::output::AppError;

/// Default policy filename searched upward from the current working directory.
pub const DEFAULT_POLICY_FILENAME: &str = ".fastboot-policy.toml";

/// Behavior when flashing a non-protected partition while in `fastbootd`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastbootdFlashAction {
    #[default]
    Allow,
    Warn,
    Deny,
}

/// Declarative Fastboot safety policy parsed from TOML.
///
/// When no policy file is configured or discovered, no rules are enforced and
/// `power-fastboot` behaves as an unrestricted universal Fastboot CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    #[serde(default)]
    pub name: Option<String>,

    #[serde(default)]
    pub version: Option<u32>,

    /// Partitions blocked from `flash` or `erase` before any USB I/O.
    #[serde(default)]
    pub protected_partitions: Vec<String>,

    /// CLI flags blocked before any USB I/O (e.g. `disable_verification`).
    #[serde(default)]
    pub forbid_flags: Vec<String>,

    /// Action when flashing a normal partition in `fastbootd`: `allow` | `warn` | `deny`.
    #[serde(default)]
    pub fastbootd_normal_flash: FastbootdFlashAction,

    /// Commands blocked while the device is in `AeeFastboot` or `Fastbootd`.
    #[serde(default)]
    pub bootloader_only_commands: Vec<String>,

    /// Optional markers matched against `version-bootloader` for `CustomBootloader`.
    #[serde(default)]
    pub custom_bootloader_markers: Vec<String>,

    /// Automatically erase `expdb` before `fastboot boot` (default: false).
    #[serde(default)]
    pub erase_expdb_before_boot: bool,
}

/// Origin from which a [`SafetyPolicy`] was loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOrigin {
    Explicit(PathBuf),
    AutoDiscovered(PathBuf),
}

impl PolicyOrigin {
    pub fn path(&self) -> &Path {
        match self {
            Self::Explicit(p) | Self::AutoDiscovered(p) => p.as_path(),
        }
    }
}

/// A loaded policy paired with its source path.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub origin: PolicyOrigin,
    pub policy: SafetyPolicy,
}

/// Static operation evaluated strictly before opening USB.
#[derive(Debug, Clone)]
pub enum StaticOp<'a> {
    Flash {
        partition: &'a str,
        disable_verification: bool,
        disable_verity: bool,
    },
    Erase {
        partition: &'a str,
    },
}

/// Mode-aware operation evaluated once `DeviceMode` is known.
#[derive(Debug, Clone)]
pub struct RuntimeOp<'a> {
    pub command: &'a str,
    pub is_flash: bool,
}

/// Outcome of evaluating a policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Warn(String),
    Deny { rule: String, reason: String },
}

impl SafetyPolicy {
    /// Parse a [`SafetyPolicy`] from a TOML string.
    pub fn from_toml_str(content: &str) -> Result<Self, AppError> {
        toml::from_str(content).map_err(|e| AppError::PolicyConfig(e.to_string()))
    }

    /// Evaluate pre-USB static rules (`protected_partitions`, `forbid_flags`).
    pub fn check_static(&self, op: &StaticOp<'_>) -> PolicyDecision {
        match op {
            StaticOp::Flash {
                partition,
                disable_verification,
                disable_verity,
            } => {
                if self.is_protected_partition(partition) {
                    return PolicyDecision::Deny {
                        rule: "protected_partitions".into(),
                        reason: format!(
                            "flashing protected partition `{partition}` is forbidden by policy"
                        ),
                    };
                }
                if *disable_verification && self.is_forbidden_flag("disable_verification") {
                    return PolicyDecision::Deny {
                        rule: "forbid_flags".into(),
                        reason: "flag `--disable-verification` is forbidden by policy".into(),
                    };
                }
                if *disable_verity && self.is_forbidden_flag("disable_verity") {
                    return PolicyDecision::Deny {
                        rule: "forbid_flags".into(),
                        reason: "flag `--disable-verity` is forbidden by policy".into(),
                    };
                }
                PolicyDecision::Allow
            }
            StaticOp::Erase { partition } => {
                if self.is_protected_partition(partition) {
                    return PolicyDecision::Deny {
                        rule: "protected_partitions".into(),
                        reason: format!(
                            "erasing protected partition `{partition}` is forbidden by policy"
                        ),
                    };
                }
                PolicyDecision::Allow
            }
        }
    }

    /// Evaluate mode-aware rules after connecting and reading `DeviceMode`.
    pub fn check_runtime(&self, op: &RuntimeOp<'_>, mode: DeviceMode) -> PolicyDecision {
        if matches!(mode, DeviceMode::AeeFastboot | DeviceMode::Fastbootd)
            && self
                .bootloader_only_commands
                .iter()
                .any(|c| c.eq_ignore_ascii_case(op.command))
        {
            return PolicyDecision::Deny {
                rule: "bootloader_only_commands".into(),
                reason: format!(
                    "command `{}` is restricted to bootloader mode (current mode: {mode})",
                    op.command
                ),
            };
        }

        if op.is_flash && mode == DeviceMode::Fastbootd {
            match self.fastbootd_normal_flash {
                FastbootdFlashAction::Allow => {}
                FastbootdFlashAction::Warn => {
                    return PolicyDecision::Warn(
                        "flashing non-protected partition while in fastbootd mode (allowed with warning by policy)".into(),
                    );
                }
                FastbootdFlashAction::Deny => {
                    return PolicyDecision::Deny {
                        rule: "fastbootd_normal_flash".into(),
                        reason: "flashing partitions in fastbootd mode is denied by policy".into(),
                    };
                }
            }
        }

        PolicyDecision::Allow
    }

    fn is_protected_partition(&self, partition: &str) -> bool {
        self.protected_partitions
            .iter()
            .any(|p| p.eq_ignore_ascii_case(partition))
    }

    fn is_forbidden_flag(&self, flag: &str) -> bool {
        let normalized = flag.replace('-', "_");
        self.forbid_flags
            .iter()
            .any(|f| f.replace('-', "_").eq_ignore_ascii_case(&normalized))
    }

    /// Return custom bootloader markers as `&str` slices for mode classification.
    pub fn custom_markers(&self) -> Vec<&str> {
        self.custom_bootloader_markers
            .iter()
            .map(String::as_str)
            .collect()
    }
}

/// Discover a `.fastboot-policy.toml` file walking upward from `start_dir`.
pub fn discover_policy_path(start_dir: &Path) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join(DEFAULT_POLICY_FILENAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

/// Resolve and load the active safety policy, if any.
pub fn resolve_policy(
    explicit_path: Option<&Path>,
    no_policy: bool,
    cwd: &Path,
) -> Result<Option<LoadedPolicy>, AppError> {
    if no_policy {
        return Ok(None);
    }

    if let Some(path) = explicit_path {
        let text = std::fs::read_to_string(path).map_err(|e| {
            AppError::PolicyConfig(format!("failed to read policy `{}`: {e}", path.display()))
        })?;
        let policy = SafetyPolicy::from_toml_str(&text)?;
        return Ok(Some(LoadedPolicy {
            origin: PolicyOrigin::Explicit(path.to_path_buf()),
            policy,
        }));
    }

    if let Some(discovered) = discover_policy_path(cwd) {
        let text = std::fs::read_to_string(&discovered).map_err(|e| {
            AppError::PolicyConfig(format!(
                "failed to read policy `{}`: {e}",
                discovered.display()
            ))
        })?;
        let policy = SafetyPolicy::from_toml_str(&text)?;
        return Ok(Some(LoadedPolicy {
            origin: PolicyOrigin::AutoDiscovered(discovered),
            policy,
        }));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_POLICY: &str = r#"
name = "lk-forge-safe"
version = 1
protected_partitions = ["lk_b", "preloader", "preloader_a", "preloader_b"]
forbid_flags = ["disable_verification"]
fastbootd_normal_flash = "warn"
bootloader_only_commands = ["boot", "oem"]
"#;

    #[test]
    fn static_blocks_protected_partitions_and_forbidden_flags() {
        let policy = SafetyPolicy::from_toml_str(SAMPLE_POLICY).unwrap();

        let d1 = policy.check_static(&StaticOp::Flash {
            partition: "lk_b",
            disable_verification: false,
            disable_verity: false,
        });
        assert!(matches!(
            d1,
            PolicyDecision::Deny { ref rule, .. } if rule == "protected_partitions"
        ));

        let d2 = policy.check_static(&StaticOp::Flash {
            partition: "preloader",
            disable_verification: false,
            disable_verity: false,
        });
        assert!(matches!(
            d2,
            PolicyDecision::Deny { ref rule, .. } if rule == "protected_partitions"
        ));

        let d3 = policy.check_static(&StaticOp::Flash {
            partition: "boot_a",
            disable_verification: true,
            disable_verity: false,
        });
        assert!(matches!(
            d3,
            PolicyDecision::Deny { ref rule, .. } if rule == "forbid_flags"
        ));

        let d4 = policy.check_static(&StaticOp::Erase { partition: "lk_b" });
        assert!(matches!(
            d4,
            PolicyDecision::Deny { ref rule, .. } if rule == "protected_partitions"
        ));

        let d5 = policy.check_static(&StaticOp::Flash {
            partition: "boot_a",
            disable_verification: false,
            disable_verity: false,
        });
        assert_eq!(d5, PolicyDecision::Allow);
    }

    #[test]
    fn runtime_checks_fastbootd_warn_and_bootloader_only() {
        let policy = SafetyPolicy::from_toml_str(SAMPLE_POLICY).unwrap();

        let flash_fb = policy.check_runtime(
            &RuntimeOp {
                command: "flash",
                is_flash: true,
            },
            DeviceMode::Fastbootd,
        );
        assert!(matches!(flash_fb, PolicyDecision::Warn(_)));

        let boot_aee = policy.check_runtime(
            &RuntimeOp {
                command: "boot",
                is_flash: false,
            },
            DeviceMode::AeeFastboot,
        );
        assert!(matches!(
            boot_aee,
            PolicyDecision::Deny { ref rule, .. } if rule == "bootloader_only_commands"
        ));

        let oem_fb = policy.check_runtime(
            &RuntimeOp {
                command: "oem",
                is_flash: false,
            },
            DeviceMode::Fastbootd,
        );
        assert!(matches!(
            oem_fb,
            PolicyDecision::Deny { ref rule, .. } if rule == "bootloader_only_commands"
        ));

        let boot_lk = policy.check_runtime(
            &RuntimeOp {
                command: "boot",
                is_flash: false,
            },
            DeviceMode::NormalLk,
        );
        assert_eq!(boot_lk, PolicyDecision::Allow);
    }

    #[test]
    fn auto_discovery_walks_up_and_no_policy_disables() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();

        // No policy file -> returns None (zero restrictions)
        assert!(resolve_policy(None, false, &nested).unwrap().is_none());

        // Write .fastboot-policy.toml in parent directory
        let policy_file = tmp.path().join(DEFAULT_POLICY_FILENAME);
        std::fs::write(&policy_file, SAMPLE_POLICY).unwrap();

        let loaded = resolve_policy(None, false, &nested).unwrap().unwrap();
        assert_eq!(loaded.origin, PolicyOrigin::AutoDiscovered(policy_file));
        assert_eq!(loaded.policy.name.as_deref(), Some("lk-forge-safe"));

        // --no-policy skips auto-discovery
        assert!(resolve_policy(None, true, &nested).unwrap().is_none());
    }

    #[test]
    fn example_policy_file_parses_and_enforces_rules() {
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("examples")
            .join("policy-lk-forge.toml");
        let content = std::fs::read_to_string(&example_path).unwrap();
        let policy = SafetyPolicy::from_toml_str(&content).unwrap();
        assert_eq!(policy.fastbootd_normal_flash, FastbootdFlashAction::Warn);
        assert!(matches!(
            policy.check_static(&StaticOp::Flash {
                partition: "lk_b",
                disable_verification: false,
                disable_verity: false,
            }),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            policy.check_static(&StaticOp::Flash {
                partition: "boot_a",
                disable_verification: true,
                disable_verity: false,
            }),
            PolicyDecision::Deny { .. }
        ));
    }
}
