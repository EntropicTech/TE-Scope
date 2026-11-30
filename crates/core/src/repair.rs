use crate::{Health, read_record, save_record};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};
use time::OffsetDateTime;

const REPAIR_SCHEMA: u32 = 1;
const MAX_REPAIR_BYTES: u64 = 16 * 1024;
const CONFIRMATION_WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DismCheck {
    pub health: Health,
    pub hresult: Option<i32>,
}

impl DismCheck {
    pub fn is_healthy(self) -> bool {
        self.health == Health::Healthy && self.hresult == Some(0)
    }

    fn allows_repair(self) -> bool {
        self.health == Health::Repairable && self.hresult == Some(0)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DismRestore {
    pub hresult: Option<i32>,
    pub cleanup_hresult: Option<i32>,
}

impl DismRestore {
    pub fn succeeded(self) -> bool {
        self.hresult == Some(0) && self.cleanup_hresult.is_none()
    }

    pub fn restart_required(self) -> bool {
        const REBOOT_REQUIRED: i32 = 3010;
        const REBOOT_REQUIRED_HRESULT: i32 = 0x8007_0BC2u32 as i32;
        matches!(
            self.hresult,
            Some(REBOOT_REQUIRED | REBOOT_REQUIRED_HRESULT)
        )
    }
}

pub enum RepairConfirmation {
    Approved,
    Declined,
    Unavailable { windows_error: Option<i32> },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum RepairState {
    Checking,
    NotEligible {
        preflight: DismCheck,
    },
    AwaitingConfirmation {
        preflight: DismCheck,
    },
    Declined {
        preflight: DismCheck,
    },
    ConfirmationExpired {
        preflight: DismCheck,
    },
    ConfirmationUnavailable {
        preflight: DismCheck,
        windows_error: Option<i32>,
    },
    Restoring {
        preflight: DismCheck,
    },
    Verifying {
        preflight: DismCheck,
        restore: DismRestore,
    },
    Completed {
        preflight: DismCheck,
        restore: DismRestore,
        verification: DismCheck,
    },
}

impl RepairState {
    pub fn requires_attention(self) -> bool {
        match self {
            Self::NotEligible { preflight } => {
                preflight.hresult != Some(0)
                    || !matches!(preflight.health, Health::Healthy | Health::NonRepairable)
            }
            Self::Declined { .. } => false,
            Self::Completed {
                restore,
                verification,
                ..
            } => !restore.succeeded() || !verification.is_healthy(),
            _ => true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairReport {
    schema_version: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
    pub state: RepairState,
}

impl RepairReport {
    pub fn read(path: &Path) -> io::Result<Self> {
        let record: Self = read_record(path, MAX_REPAIR_BYTES)?;
        if record.schema_version != REPAIR_SCHEMA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported DISM repair record schema",
            ));
        }
        Ok(record)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        save_record(path, self)
    }
}

/// The caller must serialize the entire workflow with other servicing operations.
pub fn run_dism_repair(
    mut publish: impl FnMut(&RepairReport) -> io::Result<()>,
    mut full_scan: impl FnMut() -> DismCheck,
    confirm: impl FnOnce() -> RepairConfirmation,
    restore: impl FnOnce() -> DismRestore,
) -> io::Result<RepairReport> {
    let mut report = RepairReport {
        schema_version: REPAIR_SCHEMA,
        started_at: OffsetDateTime::now_utc(),
        completed_at: None,
        state: RepairState::Checking,
    };
    publish(&report)?;

    let preflight = full_scan();
    let scanned_at = Instant::now();
    report.state = if !preflight.allows_repair() {
        RepairState::NotEligible { preflight }
    } else {
        report.state = RepairState::AwaitingConfirmation { preflight };
        publish(&report)?;
        match confirm() {
            RepairConfirmation::Approved if scanned_at.elapsed() <= CONFIRMATION_WINDOW => {
                report.state = RepairState::Restoring { preflight };
                publish(&report)?;
                let restore = restore();
                report.state = RepairState::Verifying { preflight, restore };
                // An audit write failure after servicing cannot skip the verification scan.
                let _ = publish(&report);
                RepairState::Completed {
                    preflight,
                    restore,
                    verification: full_scan(),
                }
            }
            RepairConfirmation::Approved => RepairState::ConfirmationExpired { preflight },
            RepairConfirmation::Declined => RepairState::Declined { preflight },
            RepairConfirmation::Unavailable { windows_error } => {
                RepairState::ConfirmationUnavailable {
                    preflight,
                    windows_error,
                }
            }
        }
    };
    report.completed_at = Some(OffsetDateTime::now_utc());
    publish(&report)?;
    Ok(report)
}
