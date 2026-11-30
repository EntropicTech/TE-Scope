use serde::{Deserialize, Serialize};
use std::{io, path::Path};
use time::{Duration, OffsetDateTime};

pub const LIMIT: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventKey {
    pub record: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DumpStatus {
    Available,
    Missing,
    AccessDenied,
    Unverified,
    Unavailable,
    Unknown,
}

impl DumpStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Available => "Windows reported a dump and the file is present.",
            Self::Missing => "The dump Windows reported is missing.",
            Self::AccessDenied => "Windows denied read access to the reported dump.",
            Self::Unverified => "The reported file could not be matched to this incident.",
            Self::Unavailable => "The reported dump could not be checked.",
            Self::Unknown => "Dump availability is unknown for this restart.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    BugcheckReport,
    KernelPower,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::BugcheckReport => "Windows bugcheck report (1001)",
            Self::KernelPower => "Kernel-Power (41)",
        }
    }
}

pub struct CrashEvent {
    pub key: EventKey,
    pub source: Source,
    pub code: Option<u32>,
    pub dump: DumpStatus,
}

#[derive(Clone, Copy, Serialize)]
pub struct ContextEvent {
    pub key: EventKey,
    pub provider: &'static str,
    pub event_id: u16,
}

#[derive(Clone, Serialize)]
pub struct Crash {
    pub key: EventKey,
    pub source: Source,
    pub code: Option<u32>,
    pub dump: DumpStatus,
    pub nearby: Vec<ContextEvent>,
    #[serde(skip)]
    pub related: Option<EventKey>,
}

impl Crash {
    pub fn anchor(&self) -> EventKey {
        self.related
            .filter(|event| event.time < self.key.time)
            .unwrap_or(self.key)
    }

    pub fn kind_label(&self) -> &'static str {
        match self.code {
            Some(_) => "Confirmed blue screen",
            None if self.source == Source::BugcheckReport => {
                "Windows bugcheck report · stop code unavailable"
            }
            None => "Unexpected restart · cause unknown",
        }
    }
}

#[derive(Debug, Default)]
pub struct Analysis {
    pub code: Option<u32>,
    pub parameters: [Option<u64>; 4],
    pub module: Option<crate::timeline::ImageName>,
    pub reported_symbol_problem: bool,
}

pub const NOTE_LIMIT: usize = 500;

#[derive(Serialize)]
pub struct History {
    pub partial: bool,
    pub crashes: Vec<Crash>,
}

pub fn history(
    mut events: Vec<CrashEvent>,
    mut boots: Vec<u64>,
    mut context: Vec<ContextEvent>,
    partial: bool,
) -> History {
    boots.sort_unstable();
    events.sort_unstable_by_key(|event| event.key.record);
    context.sort_unstable_by_key(|event| std::cmp::Reverse(event.key.record));
    let mut crashes: Vec<Crash> = Vec::new();
    for event in events {
        let boot = boots.partition_point(|&record| record <= event.key.record);
        let pair = crashes.iter_mut().rev().find(|crash| {
            boot > 0
                && boots.partition_point(|&record| record <= crash.key.record) == boot
                && crash.source != event.source
                && crash.related.is_none()
                && crash.code == event.code
                && crash.code.is_some()
        });
        let (anchor, related) = match pair {
            Some(crash) if event.source == Source::KernelPower => {
                crash.related = Some(event.key);
                continue;
            }
            Some(crash) => {
                let related = crash.key;
                crash.key = event.key;
                crash.source = event.source;
                crash.dump = event.dump;
                crash.related = Some(related);
                continue;
            }
            None => (event.key, None),
        };
        crashes.push(Crash {
            key: anchor,
            source: event.source,
            code: event.code,
            dump: event.dump,
            nearby: Vec::new(),
            related,
        });
    }
    crashes.sort_unstable_by_key(|crash| std::cmp::Reverse(crash.key.record));
    crashes.truncate(LIMIT);
    for crash in &mut crashes {
        let anchor = crash.anchor();
        crash.nearby = context
            .iter()
            .copied()
            .filter(|event| {
                let elapsed = anchor.time - event.key.time;
                elapsed >= Duration::minutes(-2) && elapsed <= Duration::minutes(15)
            })
            .take(5)
            .collect();
    }
    History { partial, crashes }
}

/// WER's first event field contains the hexadecimal code followed by parameters.
pub fn wer_code(value: &str) -> Option<u32> {
    let (code, _) = value.trim().split_once(char::is_whitespace)?;
    u32::from_str_radix(
        code.strip_prefix("0x")
            .or_else(|| code.strip_prefix("0X"))?,
        16,
    )
    .ok()
    .filter(|&code| code != 0)
}

pub fn explanation(code: Option<u32>) -> (&'static str, &'static str, &'static str) {
    match code {
        Some(0x9f) => (
            "DRIVER_POWER_STATE_FAILURE",
            "A driver did not complete a power-state transition.",
            "Check device changes around sleep, wake, or shutdown and use the dump to identify the device stack.",
        ),
        Some(0x124) => (
            "WHEA_UNCORRECTABLE_ERROR",
            "Windows received an uncorrectable hardware error report.",
            "Review nearby WHEA events and inspect the hardware error record in the dump.",
        ),
        Some(0x116) => (
            "VIDEO_TDR_FAILURE",
            "Windows could not recover after the graphics stack stopped responding.",
            "Check recent graphics-driver changes and use the dump to inspect the graphics stack.",
        ),
        Some(0x133) => (
            "DPC_WATCHDOG_VIOLATION",
            "Kernel work ran too long at an elevated interrupt level.",
            "Use the dump stack to narrow down which driver or device was busy.",
        ),
        Some(0x1a) => (
            "MEMORY_MANAGEMENT",
            "Windows detected a serious inconsistency in memory management.",
            "Check the dump parameters and recent driver or memory changes.",
        ),
        Some(0xa) => (
            "IRQL_NOT_LESS_OR_EQUAL",
            "Kernel code accessed memory at an interrupt level that did not permit it.",
            "Use the dump stack to identify the code involved and review recent driver changes.",
        ),
        Some(0x50) => (
            "PAGE_FAULT_IN_NONPAGED_AREA",
            "Kernel code referenced invalid memory that was expected to be resident.",
            "Review the dump and associated driver or memory changes.",
        ),
        Some(_) => (
            "Bugcheck",
            "Windows recorded a stop code.",
            "Look up the hexadecimal code in Microsoft’s bugcheck reference and inspect a dump if available.",
        ),
        None => (
            "Unexpected restart",
            "Windows recorded an unclean shutdown without a stop code.",
            "Review the nearby events and check whether Windows was able to write a crash dump.",
        ),
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct SeenCrashes(Vec<EventKey>);

impl SeenCrashes {
    pub fn read(path: &Path) -> io::Result<Self> {
        match crate::read_record(path, 16 * 1024) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            other => other,
        }
    }

    pub fn contains(&self, crash: &Crash) -> bool {
        self.0.contains(&crash.key)
            || crash
                .related
                .is_some_and(|related| self.0.contains(&related))
    }

    pub fn mark(&mut self, path: &Path, crash: &Crash) -> io::Result<()> {
        std::fs::create_dir_all(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        let mut next = Self::read(path)?;
        for key in [Some(crash.key), crash.related].into_iter().flatten() {
            next.0.retain(|entry| *entry != key);
            next.0.push(key);
        }
        if next.0.len() > 128 {
            next.0.drain(..next.0.len() - 128);
        }
        crate::save_record(path, &next)?;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IncidentExport, ScanRecord};

    #[test]
    fn selected_crash_export_preserves_evidence_and_excludes_paths_and_addresses() {
        use crate::{
            DeviceStatus, DriverClass, DriverDevice, DriverInventory,
            timeline::{ImageName, Timeline, Window},
        };
        let now = OffsetDateTime::UNIX_EPOCH + Duration::hours(1);
        let key = EventKey {
            record: 73,
            time: now,
        };
        let crash = Crash {
            key,
            source: Source::BugcheckReport,
            code: Some(0x9f),
            dump: DumpStatus::AccessDenied,
            nearby: Vec::new(),
            related: None,
        };
        let window = Window::new(now - Duration::minutes(5), now + Duration::minutes(5)).unwrap();
        let timeline = Timeline::new(window, Some(key), Vec::new(), Vec::new());
        let other = Timeline::new(
            window,
            Some(EventKey {
                record: 99,
                time: now,
            }),
            Vec::new(),
            Vec::new(),
        );
        let drivers = DriverInventory {
            collected_at: now,
            partial: false,
            devices: vec![DriverDevice {
                class: DriverClass::Display,
                name: Some("Radeon RX 7900 XT".into()),
                provider: Some(r"C:\Users\Private\driver.inf".into()),
                version: Some("32.0.23001.1".into()),
                package_date: None,
                age_days: None,
                status: DeviceStatus::NoProblemReported,
                problem_device_hash: Some([1; 32]),
            }],
        };
        let analysis = Analysis {
            code: Some(0x9f),
            parameters: [Some(0xffffaaaaaaaaaa01), None, None, None],
            module: ImageName::parse("example.sys"),
            reported_symbol_problem: true,
        };
        let note = "Waking the PC from sleep.";
        let export = IncidentExport::from_crash(
            &crash,
            Some(&timeline),
            Some(&drivers),
            Some(&analysis),
            note,
        )
        .unwrap();
        let json = export.crash.as_ref().unwrap();
        let record: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(record["record"]["record"], 73);
        assert_eq!(record["dump_status"], "access_denied");
        assert_eq!(record["owner_note"], note);
        assert_eq!(record["debugger_summary"]["reported_module"], "example.sys");
        assert_eq!(
            record["driver_snapshot"]["packages"][0]["version"],
            "32.0.23001.1"
        );
        assert!(record["driver_snapshot"]["packages"][0]["provider"].is_null());
        for text in [&export.summary, json] {
            assert!(
                !text.contains("Private")
                    && !text.contains("parameters")
                    && !text.contains("aaaaaa01")
                    && !text.contains("problem_device_hash")
            );
        }
        assert!(
            IncidentExport::from_crash(&crash, Some(&other), None, None, "")
                .unwrap()
                .timeline
                .is_none()
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("selected-incident.zip");
        export.save_new(&path).unwrap();
        let mut zip = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        assert_eq!(zip.len(), 4);
        for (name, expected) in [
            ("summary.md", &export.summary),
            ("manifest.json", &export.manifest),
            ("crash.json", json),
            ("timeline.json", export.timeline.as_ref().unwrap()),
        ] {
            let mut saved = String::new();
            std::io::Read::read_to_string(&mut zip.by_name(name).unwrap(), &mut saved).unwrap();
            assert_eq!(&saved, expected);
        }
    }

    #[test]
    fn confirmed_and_uncoded_crashes_stay_distinct_and_exports_redact_raw_fields() {
        fn event(record: u64, source: Source, code: Option<u32>) -> CrashEvent {
            CrashEvent {
                key: EventKey {
                    record,
                    time: OffsetDateTime::UNIX_EPOCH + Duration::seconds(record as i64),
                },
                source,
                code,
                dump: DumpStatus::Unknown,
            }
        }
        let raw = "0x0000009f (0xffffaaaaaaaaaa01, 0x0, 0x0, 0x0)";
        let report = event(120, Source::BugcheckReport, wer_code(raw));
        let power = event(119, Source::KernelPower, Some(0x9f));
        let first_key = power.key;
        let unclean = event(145, Source::KernelPower, None);
        let unknown = event(165, Source::KernelPower, Some(0xdead));
        let history = history(
            vec![report, power, unclean, unknown],
            vec![100, 140, 160],
            Vec::new(),
            false,
        );
        assert_eq!(history.crashes.len(), 3);
        assert_eq!(history.crashes[0].code, Some(0xdead));
        assert_eq!(history.crashes[1].code, None);
        assert_eq!(history.crashes[2].source, Source::BugcheckReport);
        assert_eq!(history.crashes[2].related, Some(first_key));
        assert!(SeenCrashes(vec![first_key]).contains(&history.crashes[2]));
        let export =
            IncidentExport::from_scan_with_bugchecks(&ScanRecord::started(), Some(&history))
                .unwrap();
        assert!(export.summary.contains("DRIVER_POWER_STATE_FAILURE"));
        assert!(export.summary.contains("Unexpected restart"));
        assert!(!export.evidence.contains("0xffffaaaaaaaaaa01"));
        assert!(!export.evidence.contains("related"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&export.manifest).unwrap()["schema_version"],
            6
        );
        assert!(wer_code("0x00000000 (0x0)").is_none());
        assert!(wer_code("bad input").is_none());

        let directory = tempfile::tempdir().unwrap();
        let preferences = directory.path().join("seen.json");
        let mut seen = SeenCrashes::read(&preferences).unwrap();
        assert!(!seen.contains(&history.crashes[2]));
        seen.mark(&preferences, &history.crashes[2]).unwrap();
        let reopened = SeenCrashes::read(&preferences).unwrap();
        assert!(reopened.contains(&history.crashes[2]));
        assert!(!reopened.contains(&history.crashes[0]));

        let zip = directory.path().join("incident.zip");
        export.save_new(&zip).unwrap();
        let mut zip = zip::ZipArchive::new(std::fs::File::open(zip).unwrap()).unwrap();
        let mut saved = String::new();
        std::io::Read::read_to_string(&mut zip.by_name("scan.jsonl").unwrap(), &mut saved).unwrap();
        assert_eq!(saved, export.evidence);
    }
}
