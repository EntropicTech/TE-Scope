//! Compare completed read-only scans for the notification-area host.

use crate::{CheckStatus, DeviceProblemKey, DeviceStatus, Health, ScanRecord, SmartHealth};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::{collections::VecDeque, io};
use time::OffsetDateTime;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Key {
    ComponentStore { non_repairable: bool },
    SystemFiles,
    FileSystem { drive: char },
    Device { hash: [u8; 32], code: u32 },
    Smart { disk: u32, model: String },
}

pub struct Finding {
    key: Key,
    pub details: Details,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Details {
    pub subject: String,
    pub evidence: String,
    #[serde(with = "time::serde::rfc3339")]
    pub completed_at: OffsetDateTime,
}

impl Finding {
    pub fn device_key(&self) -> Option<DeviceProblemKey> {
        match self.key {
            Key::Device { hash, code } => Some(DeviceProblemKey {
                device_hash: hash,
                code,
            }),
            _ => None,
        }
    }
}

impl Details {
    pub fn read(path: &Path) -> io::Result<Self> {
        crate::read_record(path, 8 * 1024)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::save_record(path, self)
    }
}

const HISTORY_LIMIT: usize = 100;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Ledger {
    #[serde(with = "time::serde::rfc3339::option")]
    last_completed: Option<OffsetDateTime>,
    active: Vec<Key>,
    #[serde(default)]
    history: VecDeque<Details>,
}

impl Ledger {
    pub fn read(path: &Path) -> io::Result<Self> {
        let mut ledger: Self = crate::read_record(path, 1024 * 1024)?;
        ledger.trim_history();
        Ok(ledger)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::save_record(path, self)
    }

    pub fn record_alerts(&mut self, eligible: &[Finding]) {
        self.history
            .extend(eligible.iter().map(|finding| finding.details.clone()));
        self.trim_history();
    }

    fn trim_history(&mut self) {
        let excess = self.history.len().saturating_sub(HISTORY_LIMIT);
        self.history.drain(..excess);
    }

    pub fn recent_alerts(self) -> Vec<Details> {
        self.history.into_iter().rev().collect()
    }

    /// Advance once per completed scan. Establishing a baseline treats existing
    /// findings as known. The caller persists this before posting any alerts.
    pub fn observe(&mut self, scan: &ScanRecord, baseline: bool) -> Option<Vec<Finding>> {
        let completed_at = scan.completed_at?;
        if scan.health == Health::InProgress
            || completed_at < scan.started_at
            || self.last_completed.is_some_and(|last| completed_at <= last)
        {
            return None;
        }
        self.last_completed = Some(completed_at);
        let findings = findings_from(scan, completed_at);
        self.active.retain(|key| {
            findings.iter().any(|finding| &finding.key == key) || !cleared(scan, key)
        });
        let mut new = Vec::new();
        for finding in findings {
            if !self.active.contains(&finding.key) {
                self.active.push(finding.key.clone());
                if !baseline {
                    new.push(finding);
                }
            }
        }
        Some(new)
    }

    pub fn still_active(&self, finding: &Finding) -> bool {
        self.active.contains(&finding.key)
    }
}

fn findings_from(scan: &ScanRecord, completed_at: OffsetDateTime) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut add = |key, subject: String, evidence| {
        findings.push(Finding {
            key,
            details: Details {
                subject: subject
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .take(256)
                    .collect(),
                evidence,
                completed_at,
            },
        });
    };
    if scan.hresult == Some(0) && matches!(scan.health, Health::Repairable | Health::NonRepairable)
    {
        add(
            Key::ComponentStore {
                non_repairable: scan.health == Health::NonRepairable,
            },
            "Windows component store".into(),
            scan.health.summary().into(),
        );
    }
    if let Some(sfc) = &scan.sfc
        && sfc.status == CheckStatus::IntegrityViolations
    {
        add(
            Key::SystemFiles,
            "Windows protected files".into(),
            sfc.display(),
        );
    }
    for volume in scan.volumes.iter().flatten() {
        if volume.drive.is_ascii_uppercase()
            && volume.result.status == CheckStatus::PossibleFilesystemErrors
        {
            add(
                Key::FileSystem {
                    drive: volume.drive,
                },
                format!("File system on {}:", volume.drive),
                volume.result.display(),
            );
        }
    }
    for drive in scan.storage.iter().flat_map(|storage| &storage.drives) {
        if let (Some(disk), Some(model)) = (drive.disk_number, &drive.model)
            && smart_warning(&drive.smart) == Some(true)
        {
            add(
                Key::Smart {
                    disk,
                    model: model.clone(),
                },
                drive.label(),
                drive.smart.summary(),
            );
        }
    }
    for device in scan.drivers.iter().flat_map(|inventory| &inventory.devices) {
        if let Some(key) = device.problem_key() {
            let name = device
                .name
                .clone()
                .unwrap_or_else(|| device.class.label().into());
            add(
                Key::Device {
                    hash: key.device_hash,
                    code: key.code,
                },
                name,
                device.status.label(),
            );
        }
    }
    findings
}

fn smart_warning(smart: &SmartHealth) -> Option<bool> {
    match smart {
        SmartHealth::Nvme { log } => Some(log.critical_warning != 0),
        SmartHealth::WindowsPrediction { failure_predicted } => Some(*failure_predicted),
        SmartHealth::Unavailable => None,
    }
}

fn cleared(scan: &ScanRecord, key: &Key) -> bool {
    match key {
        Key::ComponentStore { .. } => {
            scan.hresult == Some(0)
                && matches!(
                    scan.health,
                    Health::Healthy | Health::Repairable | Health::NonRepairable
                )
        }
        Key::SystemFiles => scan
            .sfc
            .as_ref()
            .is_some_and(|sfc| sfc.status == CheckStatus::Clean),
        Key::FileSystem { drive } => scan
            .volumes
            .iter()
            .flatten()
            .any(|volume| volume.drive == *drive && volume.result.status == CheckStatus::Clean),
        Key::Smart { disk, model } => {
            scan.storage
                .iter()
                .flat_map(|storage| &storage.drives)
                .any(|drive| {
                    drive.disk_number == Some(*disk)
                        && drive.model.as_ref() == Some(model)
                        && smart_warning(&drive.smart) == Some(false)
                })
        }
        // A full device inventory can establish that a problem is no longer present
        // only when every problem has an identity. Partial reads preserve the baseline.
        Key::Device { .. } => scan.drivers.as_ref().is_some_and(|inventory| {
            !inventory.partial
                && inventory.devices.iter().all(|device| match device.status {
                    DeviceStatus::Problem { .. } => device.problem_key().is_some(),
                    DeviceStatus::NoProblemReported => true,
                    DeviceStatus::Unavailable => false,
                })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckResult, DriverClass, DriverDevice, DriverInventory, VolumeCheck};
    use time::Duration;

    fn scan(seconds: i64, health: Health) -> ScanRecord {
        let mut scan = ScanRecord::started();
        scan.started_at = OffsetDateTime::UNIX_EPOCH + Duration::seconds(seconds);
        scan.completed_at = Some(scan.started_at + Duration::seconds(1));
        scan.health = health;
        scan.hresult = Some(0);
        scan
    }

    #[test]
    fn silence_baseline_and_repeat_until_conclusive_clear_even_after_restart() {
        let path = tempfile::tempdir().unwrap();
        let path_file = path.path().join("ledger.json");
        let mut ledger = Ledger::default();
        assert!(
            ledger
                .observe(&scan(0, Health::Repairable), true)
                .unwrap()
                .is_empty()
        );
        ledger.save(&path_file).unwrap();
        let mut ledger = Ledger::read(&path_file).unwrap();
        assert!(
            ledger
                .observe(&scan(2, Health::InProgress), false)
                .is_none()
        );
        assert!(
            ledger
                .observe(&scan(4, Health::Inconclusive), false)
                .unwrap()
                .is_empty()
        );
        assert!(
            ledger
                .observe(&scan(6, Health::Repairable), false)
                .unwrap()
                .is_empty()
        );
        assert!(ledger.observe(&scan(4, Health::Healthy), false).is_none());
        assert!(
            ledger
                .observe(&scan(8, Health::Healthy), false)
                .unwrap()
                .is_empty()
        );
        let findings = ledger
            .observe(&scan(10, Health::Repairable), false)
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].details.subject, "Windows component store");
    }

    #[test]
    fn devices_and_volumes_route_to_their_own_exact_findings() {
        let mut ledger = Ledger::default();
        let mut scan = scan(0, Health::Healthy);
        let mut device = DriverDevice {
            class: DriverClass::Network,
            name: Some("Fixture network adapter".into()),
            provider: None,
            version: None,
            package_date: None,
            age_days: None,
            status: DeviceStatus::Problem { code: 10 },
            problem_device_hash: Some([7; 32]),
        };
        scan.drivers = Some(DriverInventory {
            collected_at: scan.started_at,
            partial: false,
            devices: vec![device.clone()],
        });
        scan.volumes = Some(vec![VolumeCheck {
            drive: 'D',
            result: CheckResult {
                status: CheckStatus::PossibleFilesystemErrors,
                exit_code: Some(3),
                windows_error: None,
            },
        }]);
        let findings = ledger.observe(&scan, false).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].details.subject, "File system on D:");
        assert_eq!(findings[1].device_key(), device.problem_key());
        device.status = DeviceStatus::Problem { code: 43 };
        let inventory = scan.drivers.as_mut().unwrap();
        inventory.partial = true;
        inventory.devices = vec![device.clone()];
        scan.completed_at = scan.completed_at.map(|time| time + Duration::seconds(2));
        scan.volumes = None;
        let changed = ledger.observe(&scan, false).unwrap();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].device_key(), device.problem_key());
        assert!(ledger.still_active(&findings[0]));
        assert!(ledger.still_active(&findings[1]));
    }

    #[test]
    fn older_ledgers_open_and_history_retains_immutable_findings_newest_first() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("ledger.json");
        std::fs::write(&path, r#"{"last_completed":null,"active":[]}"#).unwrap();
        let mut ledger = Ledger::read(&path).unwrap();
        assert!(ledger.clone().recent_alerts().is_empty());

        for sequence in 0..=HISTORY_LIMIT {
            let at = i64::try_from(sequence).unwrap() * 4;
            let fresh = ledger
                .observe(&scan(at, Health::Repairable), false)
                .unwrap();
            assert_eq!(fresh.len(), 1);
            ledger.record_alerts(&fresh);
            let cleared = ledger
                .observe(&scan(at + 2, Health::Healthy), false)
                .unwrap();
            assert!(cleared.is_empty());
            assert!(!ledger.still_active(&fresh[0]));
        }
        ledger.save(&path).unwrap();

        let history = Ledger::read(&path).unwrap().recent_alerts();
        assert_eq!(history.len(), HISTORY_LIMIT);
        assert_eq!(
            history[0].completed_at,
            scan(400, Health::Repairable).completed_at.unwrap()
        );
        assert_eq!(
            history[99].completed_at,
            scan(4, Health::Repairable).completed_at.unwrap()
        );
        assert_eq!(history[0].subject, "Windows component store");
        assert_eq!(history[0].evidence, Health::Repairable.summary());
    }
}
