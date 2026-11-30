#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zip::{ZipWriter, write::SimpleFileOptions};

pub mod bugchecks;
pub mod capture;
pub mod health_alerts;
mod profile;
pub mod radeon_compare;
mod repair;
mod smart_test;
mod storage;
pub mod timeline;
pub use profile::{ProfileRow, ProfileVolume, SystemProfile};
pub use repair::{
    DismCheck, DismRestore, RepairConfirmation, RepairReport, RepairState, run_dism_repair,
};
pub use smart_test::{NvmeSelfTestLog, NvmeSelfTestObservation, SmartTestReport, SmartTestState};
pub use storage::{
    DriveHealth, NvmeHealth, SMART_NOTE, STORAGE_EVENT_DAYS, STORAGE_EVENT_LIMIT, SmartHealth,
    StorageEvent, StorageEvents, StorageInventory,
};

pub const SCHEMA_VERSION: u32 = 6;
const INCIDENT_SCHEMA_VERSION: u32 = 5;
const MAX_RECORD_BYTES: u64 = 512 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    InProgress,
    Healthy,
    Repairable,
    NonRepairable,
    Inconclusive,
}

impl Health {
    pub fn summary(self) -> &'static str {
        match self {
            Self::InProgress => "Scan started. No completion was recorded yet.",
            Self::Healthy => "DISM reported a healthy Windows component store.",
            Self::Repairable => "DISM reported repairable component-store corruption.",
            Self::NonRepairable => "DISM reported component-store corruption it cannot repair.",
            Self::Inconclusive => "DISM could not determine component-store health.",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRecord {
    pub schema_version: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
    pub health: Health,
    pub hresult: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sfc: Option<CheckResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<Vec<VolumeCheck>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drivers: Option<DriverInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<SystemProfile>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverClass {
    Display,
    StorageController,
    Network,
    System,
    Other,
}

impl DriverClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Display => "Graphics",
            Self::StorageController => "Storage controller",
            Self::Network => "Network",
            Self::System => "System device",
            Self::Other => "Other device",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeviceStatus {
    NoProblemReported,
    Problem { code: u32 },
    Unavailable,
}

impl DeviceStatus {
    pub fn label(self) -> String {
        match self {
            Self::NoProblemReported => "No device problem reported".into(),
            Self::Problem { code: 22 } => "Device disabled (code 22)".into(),
            Self::Problem { code } => format!("Windows device problem (code {code})"),
            Self::Unavailable => "Device status unavailable".into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriverDevice {
    pub class: DriverClass,
    pub name: Option<String>,
    pub provider: Option<String>,
    pub version: Option<String>,
    pub package_date: Option<String>,
    pub age_days: Option<u32>,
    pub status: DeviceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_device_hash: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DeviceProblemKey {
    pub device_hash: [u8; 32],
    pub code: u32,
}

impl DriverDevice {
    pub fn problem_key(&self) -> Option<DeviceProblemKey> {
        let DeviceStatus::Problem { code } = self.status else {
            return None;
        };
        Some(DeviceProblemKey {
            device_hash: self.problem_device_hash?,
            code,
        })
    }

    pub fn package_label(&self) -> String {
        let provider = self.provider.as_deref().unwrap_or("Provider unavailable");
        let version = self.version.as_deref().unwrap_or("Version unavailable");
        let date = self.package_date.as_deref().unwrap_or("Date unavailable");
        let age = self.age_days.map_or_else(
            || "Age unavailable".to_owned(),
            |days| format!("{days} days"),
        );
        format!("{provider} · {version} · {date} · {age}")
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriverInventory {
    #[serde(with = "time::serde::rfc3339")]
    pub collected_at: OffsetDateTime,
    pub partial: bool,
    pub devices: Vec<DriverDevice>,
}

pub const DRIVER_AGE_NOTE: &str = "Age is based on the INF package date. Windows inbox packages can use placeholder dates. Age alone does not establish update availability.";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Clean,
    IntegrityViolations,
    PossibleFilesystemErrors,
    Inconclusive,
}

impl CheckStatus {
    pub fn summary(self) -> &'static str {
        match self {
            Self::Clean => "No issues reported.",
            Self::IntegrityViolations => "SFC reported protected-file integrity violations.",
            Self::PossibleFilesystemErrors => {
                "Possible filesystem errors. An active volume can produce false positives."
            }
            Self::Inconclusive => "The result could not be determined.",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub status: CheckStatus,
    pub exit_code: Option<i32>,
    pub windows_error: Option<i32>,
}

impl CheckResult {
    pub fn display(&self) -> String {
        let summary = self.status.summary();
        match (self.exit_code, self.windows_error) {
            (_, Some(error)) => format!("{summary} Windows error {error}."),
            (Some(code), None) => format!("{summary} Exit code {code}."),
            (None, None) => summary.into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeCheck {
    pub drive: char,
    pub result: CheckResult,
}

pub fn classify_sfc(output: &str, exit_code: Option<i32>) -> CheckStatus {
    const CLEAN: &str = "Windows Resource Protection did not find any integrity violations.";
    const VIOLATIONS: &str = "Windows Resource Protection found integrity violations.";
    match output
        .split(['\r', '\n'])
        .map(str::trim)
        .rfind(|line| matches!(*line, CLEAN | VIOLATIONS))
    {
        Some(CLEAN) if exit_code == Some(0) => CheckStatus::Clean,
        Some(VIOLATIONS) if matches!(exit_code, Some(0 | 1)) => CheckStatus::IntegrityViolations,
        _ => CheckStatus::Inconclusive,
    }
}

pub fn classify_chkdsk(output: &str, exit_code: Option<i32>) -> CheckStatus {
    match exit_code {
        Some(0) => CheckStatus::Clean,
        Some(1) => CheckStatus::PossibleFilesystemErrors,
        Some(2 | 3)
            if output.lines().map(str::trim).any(|line| {
                matches!(
                    line,
                    "Windows found problems with the file system."
                        | "Windows has found problems with the file system."
                )
            }) =>
        {
            CheckStatus::PossibleFilesystemErrors
        }
        _ => CheckStatus::Inconclusive,
    }
}

impl ScanRecord {
    pub fn started() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            started_at: OffsetDateTime::now_utc(),
            completed_at: None,
            health: Health::InProgress,
            hresult: None,
            sfc: None,
            volumes: None,
            drivers: None,
            storage: None,
            profile: None,
        }
    }

    pub fn finish(&mut self, health: Health, hresult: Option<i32>) {
        self.completed_at = Some(OffsetDateTime::now_utc());
        self.health = health;
        self.hresult = hresult;
    }

    pub fn read(path: &Path) -> io::Result<Self> {
        let record: Self = read_record(path, MAX_RECORD_BYTES)?;
        if !(1..=SCHEMA_VERSION).contains(&record.schema_version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported scan record schema",
            ));
        }
        Ok(record)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        save_record(path, self)
    }
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> io::Result<T> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "result record exceeds the size limit",
        ));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn save_record(path: &Path, record: &impl Serialize) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("missing result record directory"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut temporary, record)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

pub struct IncidentExport {
    pub summary: String,
    pub evidence: String,
    pub manifest: String,
    pub timeline: Option<String>,
    pub telemetry: Option<String>,
    pub crash: Option<String>,
}

const SCAN_EXPORT_SOURCES: &[&str] = &[
    "DISM DismCheckImageHealth (ScanImage)",
    "SFC /verifyonly",
    "CHKDSK status-only",
    "SetupAPI installed driver properties and Configuration Manager device status",
    "Windows storage SMART properties and failure prediction",
    "Windows Event Log System storage events",
    "Windows system, firmware, processor, memory and local volume metadata",
];

#[derive(Serialize)]
struct IncidentScan<'a> {
    schema_version: u32,
    #[serde(with = "time::serde::rfc3339")]
    started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    completed_at: Option<OffsetDateTime>,
    health: Health,
    hresult: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sfc: Option<&'a CheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    volumes: Option<&'a [VolumeCheck]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drivers: Option<IncidentDrivers<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage: Option<&'a StorageInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a SystemProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bugchecks: Option<&'a bugchecks::History>,
}

#[derive(Serialize)]
struct IncidentDrivers<'a> {
    #[serde(with = "time::serde::rfc3339")]
    collected_at: OffsetDateTime,
    partial: bool,
    devices: Vec<IncidentDevice<'a>>,
}

#[derive(Serialize)]
struct IncidentDevice<'a> {
    class: DriverClass,
    name: Option<&'a str>,
    provider: Option<&'a str>,
    version: Option<&'a str>,
    package_date: Option<&'a str>,
    age_days: Option<u32>,
    status: DeviceStatus,
}

impl<'a> From<&'a ScanRecord> for IncidentScan<'a> {
    fn from(scan: &'a ScanRecord) -> Self {
        Self {
            schema_version: scan.schema_version.min(INCIDENT_SCHEMA_VERSION),
            started_at: scan.started_at,
            completed_at: scan.completed_at,
            health: scan.health,
            hresult: scan.hresult,
            sfc: scan.sfc.as_ref(),
            volumes: scan.volumes.as_deref(),
            drivers: scan.drivers.as_ref().map(|inventory| IncidentDrivers {
                collected_at: inventory.collected_at,
                partial: inventory.partial,
                devices: inventory
                    .devices
                    .iter()
                    .map(|device| IncidentDevice {
                        class: device.class,
                        name: device.name.as_deref(),
                        provider: device.provider.as_deref(),
                        version: device.version.as_deref(),
                        package_date: device.package_date.as_deref(),
                        age_days: device.age_days,
                        status: device.status,
                    })
                    .collect(),
            }),
            storage: scan.storage.as_ref(),
            profile: scan.profile.as_ref(),
            bugchecks: None,
        }
    }
}

impl IncidentExport {
    pub fn from_scan(scan: &ScanRecord) -> Result<Self, Box<dyn std::error::Error>> {
        Self::from_scan_with_bugchecks(scan, None)
    }

    pub fn from_scan_with_bugchecks(
        scan: &ScanRecord,
        history: Option<&bugchecks::History>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let started = scan.started_at.format(&Rfc3339)?;
        let completed = scan
            .completed_at
            .map(|time| time.format(&Rfc3339))
            .transpose()?;
        let completion = completed.as_deref().unwrap_or("Unavailable");
        let status = scan.hresult.map(|code| format!("0x{:08X}", code as u32));
        let status = status.as_deref().unwrap_or("Unavailable");
        let mut summary = format!(
            "# Windows read-only checks\n\n## DISM component store\n\n{}\n\n- Started (UTC): {started}\n- Completed (UTC): {completion}\n- Windows status: {status}\n",
            scan.health.summary()
        );
        summary.push_str("\n## SFC protected files\n\n");
        match &scan.sfc {
            Some(result) => summary.push_str(&format!("{}\n", result.display())),
            None => summary.push_str("No result recorded.\n"),
        }
        summary.push_str("\n## CHKDSK filesystems\n\n");
        match &scan.volumes {
            Some(volumes) if volumes.is_empty() => {
                summary.push_str("No eligible fixed NTFS volumes with drive letters.\n")
            }
            Some(volumes) => {
                for volume in volumes {
                    summary.push_str(&format!(
                        "- {}: {}\n",
                        volume.drive,
                        volume.result.display()
                    ));
                }
            }
            None => summary.push_str("No results recorded or volume discovery failed.\n"),
        }
        summary.push_str("\n## System profile\n\n");
        if let Some(profile) = &scan.profile {
            summary.push_str(&format!(
                "Captured: {}\n\n",
                profile.collected_at.format(&Rfc3339)?
            ));
            let mut section = "";
            for row in scan.profile_rows() {
                if section != row.section {
                    section = row.section;
                    summary.push_str(&format!("\n### {section}\n\n"));
                }
                summary.push_str(&format!("- **{}:** {}\n", row.name, row.value));
            }
        } else {
            summary.push_str("No system profile recorded.\n");
        }
        summary.push_str("\n## Priority drivers and device status\n\n");
        if let Some(inventory) = &scan.drivers {
            summary.push_str(&format!(
                "Observed (UTC): {}\n\n{DRIVER_AGE_NOTE}\n\n",
                inventory.collected_at.format(&Rfc3339)?
            ));
            if inventory.partial {
                summary.push_str("Inventory coverage is partial.\n\n");
            }
            if inventory.devices.is_empty() {
                summary.push_str("No priority devices returned.\n");
            }
            for device in &inventory.devices {
                summary.push_str(&format!(
                    "- {} / {} / {} / {}\n",
                    device.class.label(),
                    device
                        .name
                        .as_deref()
                        .unwrap_or("Device description unavailable"),
                    device.package_label(),
                    device.status.label()
                ));
            }
        } else {
            summary.push_str("No driver inventory recorded.\n");
        }
        summary.push_str("\n## Drive health and recent storage events\n\n");
        if let Some(storage) = &scan.storage {
            summary.push_str(&format!(
                "Observed (UTC): {}\n\n{SMART_NOTE}\n\n",
                storage.collected_at.format(&Rfc3339)?
            ));
            if storage.partial {
                summary.push_str("Drive inventory coverage is partial.\n\n");
            }
            if storage.drives.is_empty() {
                summary.push_str("No disk interfaces returned.\n\n");
            }
            for drive in &storage.drives {
                summary.push_str(&format!(
                    "### {}\n\n{}\n\n",
                    drive.label(),
                    drive.smart.summary()
                ));
                if let SmartHealth::Nvme { log } = &drive.smart {
                    for (label, value) in log.readings() {
                        summary.push_str(&format!("- {label}: {value}\n"));
                    }
                    summary.push('\n');
                }
            }
            summary.push_str(&format!(
                "### Windows System log · last {STORAGE_EVENT_DAYS} days\n\n"
            ));
            match &storage.recent_events {
                Some(events) => {
                    if events.partial {
                        summary.push_str(
                            "Event results are partial or reached the collection limit.\n\n",
                        );
                    }
                    if events.events.is_empty() {
                        summary.push_str("No matching storage events returned.\n");
                    }
                    for event in &events.events {
                        summary.push_str(&format!(
                            "- {} · {} · {} {} · {} · System record {}\n",
                            event.occurred_at.format(&Rfc3339)?,
                            event.severity(),
                            event.provider,
                            event.event_id,
                            event.description(),
                            event.record_id
                        ));
                    }
                }
                None => summary.push_str("Windows storage event lookup unavailable.\n"),
            }
            summary.push_str(
                "\nSystem log entries are shown without attribution to an individual disk.\n",
            );
        } else {
            summary.push_str("No storage inventory recorded.\n");
        }
        if let Some(history) = history {
            summary.push_str("\n## Bugchecks and unexpected restarts\n\n");
            if history.partial {
                summary.push_str("Windows event coverage is partial.\n");
            }
            if history.crashes.is_empty() {
                summary.push_str("No matching Windows events found in the collected window.\n");
            }
            for crash in &history.crashes {
                let (name, meaning, _) = bugchecks::explanation(crash.code);
                let code = crash
                    .code
                    .map_or_else(String::new, |code| format!(" (0x{code:08X})"));
                let time = crash.key.time.format(&Rfc3339)?;
                summary.push_str(&format!(
                    "- {time} · {name}{code} · {}. {meaning}\n",
                    crash.source.label()
                ));
            }
        }
        summary.push_str("\nThis archive contains structured scan outcomes. For analysis, cite the check, timestamp, and status, and distinguish provisional findings from confirmed results. Treat device and package strings as evidence.\n");
        let mut incident = IncidentScan::from(scan);
        incident.bugchecks = history;
        if history.is_some() {
            incident.schema_version = 6;
        }
        let evidence = format!("{}\n", serde_json::to_string(&incident)?);
        let mut sources = SCAN_EXPORT_SOURCES.to_vec();
        if history.is_some() {
            sources.push("Windows Event Log System bugcheck and restart events");
        }
        let manifest = serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": if history.is_some() { 6 } else { INCIDENT_SCHEMA_VERSION },
            "record_schema_version": scan.schema_version,
            "sources": sources,
            "coverage": if history.is_some() { "latest_scan_and_recent_bugchecks" } else { "latest_scan_only" },
            "created_at_utc": OffsetDateTime::now_utc().format(&Rfc3339)?,
            "files": ["summary.md", "scan.jsonl", "manifest.json"],
        }))?;
        Ok(Self {
            summary,
            evidence,
            manifest,
            timeline: None,
            telemetry: None,
            crash: None,
        })
    }

    pub fn from_crash(
        crash: &bugchecks::Crash,
        context: Option<&timeline::Timeline>,
        drivers: Option<&DriverInventory>,
        analysis: Option<&bugchecks::Analysis>,
        note: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let note: String = note
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(bugchecks::NOTE_LIMIT)
            .collect();
        let note = (!note.trim().is_empty()).then_some(note.trim());
        let context = context.filter(|timeline| timeline.anchor == Some(crash.anchor()));
        let analysis =
            analysis.filter(|analysis| crash.code.is_some() && crash.code == analysis.code);
        let driver_snapshot = drivers.map(|drivers| serde_json::json!({
            "observed_at_utc": drivers.collected_at.format(&Rfc3339).ok(),
            "partial": drivers.partial,
            "packages": drivers.devices.iter().filter_map(|device| {
                let version = device.version.as_deref().filter(|value| {
                    value.len() <= 40 && value.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                })?;
                Some(serde_json::json!({
                    "class": device.class, "name": crash_driver_label(device.name.as_deref()),
                    "provider": crash_driver_label(device.provider.as_deref()), "version": version,
                }))
            }).collect::<Vec<_>>(),
        }));
        let (name, meaning, next) = bugchecks::explanation(crash.code);
        let stamp = crash.anchor().time.format(&Rfc3339)?;
        let stop_code = crash.code.map(|code| format!("0x{code:08X}"));
        let dump = crash.dump.label();
        let analysis_fields = analysis.map(|analysis| {
            serde_json::json!({
                "reported_module": analysis.module.as_ref().map(timeline::ImageName::as_str),
                "reported_symbol_problem": analysis.reported_symbol_problem,
                "attribution": "debugger lead",
            })
        });
        let evidence = serde_json::to_string_pretty(&serde_json::json!({
            "incident_kind": crash.kind_label(), "anchor": crash.anchor(), "record": crash.key,
            "related_record": crash.related, "source": crash.source, "stop_code": stop_code,
            "dump_status": crash.dump, "nearby_system_records": crash.nearby,
            "driver_snapshot": driver_snapshot, "debugger_summary": analysis_fields, "owner_note": note,
        }))?;
        let mut summary = format!(
            "# {}\n\n{meaning}\n\n- Windows recorded the restart at {stamp}.\n- {dump}\n\n{next}\n",
            crash.kind_label()
        );
        if let Some(code) = &stop_code {
            summary.push_str(&format!("\nStop code `{code}` ({name}).\n"));
        }
        if let Some(analysis) = analysis {
            if let Some(module) = &analysis.module {
                summary.push_str(&format!(
                    "\nDebugger lead `{}`. Treat it as a clue.\n",
                    module.as_str()
                ));
            }
            if analysis.reported_symbol_problem {
                summary.push_str("\nThe debugger reported a symbol problem.\n");
            }
        }
        if let Some(note) = note {
            summary.push_str("\n## Owner note\n\n");
            for line in note.lines() {
                summary.push_str("    ");
                summary.push_str(line);
                summary.push('\n');
            }
        }
        let timeline = context.map(serde_json::to_string_pretty).transpose()?;
        if context.is_some() {
            summary.push_str("\nNearby structured Windows events and source coverage are in `timeline.json`. Time proximity gives context for investigation.\n");
        } else {
            summary.push_str(
                "\nThis export includes the crash record and any nearby System records from history. The separately collected incident timeline is unavailable.\n",
            );
        }
        if let Some(drivers) = drivers {
            summary.push_str(&format!(
                "\nDriver versions are from the inventory recorded at {}.\n",
                drivers.collected_at.format(&Rfc3339)?
            ));
        }
        let mut files = vec!["summary.md", "crash.json", "manifest.json"];
        if timeline.is_some() {
            files.push("timeline.json");
        }
        let manifest = serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 10, "coverage": "selected_restart", "files": files,
            "created_at_utc": OffsetDateTime::now_utc().format(&Rfc3339)?,
        }))?;
        Ok(Self {
            summary,
            evidence: String::new(),
            manifest,
            timeline,
            telemetry: None,
            crash: Some(evidence),
        })
    }

    pub fn from_timeline(
        scan: Option<&ScanRecord>,
        timeline: &timeline::Timeline,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::from_collected_evidence(scan, Some(timeline), None)
    }

    pub fn from_capture(
        scan: Option<&ScanRecord>,
        timeline: Option<&timeline::Timeline>,
        capture: &capture::Capture,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::from_collected_evidence(scan, timeline, Some(capture))
    }

    fn from_collected_evidence(
        scan: Option<&ScanRecord>,
        timeline: Option<&timeline::Timeline>,
        capture: Option<&capture::Capture>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (mut summary, evidence) = match scan {
            Some(scan) => {
                let bundle = Self::from_scan(scan)?;
                (bundle.summary, bundle.evidence)
            }
            None => (
                "# Windows incident\n\nRead-only scan snapshot unavailable.\n".into(),
                String::new(),
            ),
        };
        let mut sources = Vec::new();
        let mut files = vec!["summary.md", "manifest.json"];
        if scan.is_some() {
            sources.extend_from_slice(SCAN_EXPORT_SOURCES);
            files.insert(1, "scan.jsonl");
        }
        let timeline = timeline
            .map(|timeline| {
                summary.push('\n');
                summary.push_str(&timeline.text()?);
                sources.push(
                    "Windows Event Log Application, System, and Kernel-PnP Configuration timeline",
                );
                files.push("timeline.json");
                Ok::<_, Box<dyn std::error::Error>>(serde_json::to_string_pretty(timeline)?)
            })
            .transpose()?;
        let telemetry = capture
            .map(|capture| {
                summary.push('\n');
                summary.push_str(&capture.text()?);
                sources.push(
                    "Windows PDH, physical memory, and process sampling during an explicit capture",
                );
                if capture.radeon_model.is_some() {
                    sources.push("AMD ADLX sensor readings for the selected Radeon adapter");
                }
                files.push("telemetry.json");
                Ok::<_, Box<dyn std::error::Error>>(serde_json::to_string_pretty(capture)?)
            })
            .transpose()?;
        let coverage = match (scan.is_some(), timeline.is_some(), telemetry.is_some()) {
            (true, true, true) => "telemetry_and_timeline_and_latest_scan",
            (false, true, true) => "telemetry_and_timeline",
            (true, false, true) => "telemetry_and_latest_scan",
            (false, false, true) => "telemetry_only",
            (true, _, false) => "timeline_and_latest_scan",
            (false, _, false) => "timeline_only",
        };
        let manifest = serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": if timeline.is_some() { 9 } else { 8 },
            "record_schema_version": scan.map(|scan| scan.schema_version),
            "sources": sources,
            "coverage": coverage,
            "created_at_utc": OffsetDateTime::now_utc().format(&Rfc3339)?,
            "files": files,
        }))?;
        Ok(Self {
            summary,
            evidence,
            manifest,
            timeline,
            telemetry,
            crash: None,
        })
    }

    pub fn save_new(&self, path: &Path) -> io::Result<()> {
        let directory = path
            .parent()
            .ok_or_else(|| io::Error::other("missing export directory"))?;
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        let mut archive = ZipWriter::new(temporary.as_file_mut());
        let scan = (!self.evidence.is_empty()).then_some(("scan.jsonl", self.evidence.as_str()));
        for (name, contents) in [
            Some(("summary.md", self.summary.as_str())),
            scan,
            Some(("manifest.json", self.manifest.as_str())),
            self.timeline
                .as_deref()
                .map(|contents| ("timeline.json", contents)),
            self.telemetry
                .as_deref()
                .map(|contents| ("telemetry.json", contents)),
            self.crash
                .as_deref()
                .map(|contents| ("crash.json", contents)),
        ]
        .into_iter()
        .flatten()
        {
            archive.start_file(name, SimpleFileOptions::default())?;
            archive.write_all(contents.as_bytes())?;
        }
        archive.finish()?.sync_all()?;
        temporary.persist_noclobber(path)?;
        Ok(())
    }
}

fn crash_driver_label(label: Option<&str>) -> Option<&str> {
    label.filter(|value| {
        !value.trim().is_empty()
            && value.chars().count() <= 96
            && value
                .chars()
                .all(|c| c.is_alphanumeric() || " ()+.,_-®™&".contains(c))
    })
}
