//! Bounded reads of structured fields from the local Windows System log.

use crate::events;
use optimizer_core::{
    bugchecks::{self, ContextEvent, Crash, CrashEvent, DumpStatus, EventKey, History, Source},
    timeline::{Availability, Channel, Timeline, Window},
};
use std::{
    fs, io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::SystemTime,
};
use time::{Duration, OffsetDateTime};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};
pub(crate) const CRASHES: &str = "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12)";
pub(crate) const HARDWARE: &str = "Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (EventID=1 or EventID=17 or EventID=18 or EventID=19 or EventID=20 or EventID=46 or EventID=47)";
pub(crate) const FIELDS: [&str; 3] = [
    "Event/EventData/Data[@Name='BugcheckCode']",
    "Event/EventData/Data[@Name='param1']",
    "Event/EventData/Data[@Name='param2']",
];
pub struct CrashHistory {
    pub history: History,
    pub dumps: Vec<(EventKey, ReportedDump)>,
}

#[derive(Clone)]
pub struct ReportedDump {
    path: PathBuf,
    bytes: u64,
    modified: SystemTime,
}

impl ReportedDump {
    pub fn checked_path(&self) -> io::Result<&Path> {
        let windows = crate::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Windows)?;
        self.checked_path_in(&windows)
    }

    fn checked_path_in(&self, windows: &Path) -> io::Result<&Path> {
        let current = probe_dump(windows, &self.path).map_err(|status| match status {
            DumpStatus::AccessDenied => io::Error::from(io::ErrorKind::PermissionDenied),
            DumpStatus::Missing => io::Error::from(io::ErrorKind::NotFound),
            _ => io::Error::other("The reported dump could not be validated."),
        })?;
        if self.bytes != current.bytes || self.modified != current.modified {
            return Err(io::Error::other(
                "The reported dump changed. Refresh history and try again.",
            ));
        }
        Ok(&self.path)
    }
}

pub fn collect() -> io::Result<CrashHistory> {
    let mut crashes = Vec::new();
    let mut boots = Vec::new();
    let mut reported_paths = Vec::new();
    let mut partial = visit(CRASHES, 256, |event| {
        let source = match (event.provider.as_str(), event.id) {
            ("Microsoft-Windows-Kernel-General", 12) => {
                boots.push(event.key.record);
                return true;
            }
            ("Microsoft-Windows-WER-SystemErrorReporting", 1001) => Source::BugcheckReport,
            ("Microsoft-Windows-Kernel-Power", 41) => Source::KernelPower,
            _ => return false,
        };
        let code = match source {
            Source::BugcheckReport => event.text(1).and_then(bugchecks::wer_code),
            Source::KernelPower => event.number(0, 10),
        };
        if source == Source::BugcheckReport
            && let Some(path) = event.text(2)
        {
            reported_paths.push((event.key, PathBuf::from(path)));
        }
        crashes.push(CrashEvent {
            key: event.key,
            source,
            code: code.filter(|&code| code != 0),
            dump: DumpStatus::Unknown,
        });
        code.is_some()
    })?;
    let mut context = Vec::new();
    if !crashes.is_empty() {
        partial |= visit(HARDWARE, 128, |event| {
            if event.provider != "Microsoft-Windows-WHEA-Logger" {
                return false;
            }
            context.push(ContextEvent {
                key: event.key,
                provider: "Microsoft-Windows-WHEA-Logger",
                event_id: event.id,
            });
            true
        })
        .unwrap_or(true);
        match crate::storage_events::collect_for_days(30) {
            Ok(events) => {
                partial |= events.partial;
                for event in events.events {
                    if let Some(provider) =
                        crate::storage_events::canonical_provider(&event.provider, event.event_id)
                    {
                        context.push(ContextEvent {
                            key: EventKey {
                                record: event.record_id,
                                time: event.occurred_at,
                            },
                            provider,
                            event_id: event.event_id,
                        });
                    }
                }
            }
            Err(_) => partial = true,
        }
    }
    let mut history = bugchecks::history(crashes, boots, context, partial);
    let mut dumps = Vec::new();
    let windows = crate::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Windows);
    for crash in &mut history.crashes {
        crash.dump = match match_reported_dump(windows.as_deref().ok(), crash, &reported_paths) {
            Ok(dump) => {
                dumps.push((crash.key, dump));
                DumpStatus::Available
            }
            Err(status) => status,
        };
    }
    Ok(CrashHistory { history, dumps })
}

fn match_reported_dump(
    windows: Option<&Path>,
    crash: &Crash,
    reported_paths: &[(EventKey, PathBuf)],
) -> Result<ReportedDump, DumpStatus> {
    let (_, path) = reported_paths
        .iter()
        .find(|(key, _)| *key == crash.key)
        .ok_or(DumpStatus::Unknown)?;
    if reported_paths.iter().any(|(newer, candidate)| {
        let mut parts = path.iter();
        newer.record > crash.key.record
            && candidate.iter().all(|part| {
                parts
                    .next()
                    .is_some_and(|expected| expected.eq_ignore_ascii_case(part))
            })
            && parts.next().is_none()
    }) {
        return Err(DumpStatus::Unverified);
    }
    let dump = probe_dump(windows.ok_or(DumpStatus::Unavailable)?, path)?;
    let modified = OffsetDateTime::from(dump.modified);
    if modified < crash.anchor().time - Duration::minutes(30)
        || modified > crash.key.time + Duration::minutes(5)
    {
        return Err(DumpStatus::Unverified);
    }
    Ok(dump)
}

pub fn incident_context(anchor: EventKey) -> io::Result<Timeline> {
    let now = OffsetDateTime::now_utc();
    let window = Window::new(
        anchor.time - Duration::hours(2),
        (anchor.time + Duration::minutes(30)).min(now),
    )?;
    crate::timeline::collect_restart_context(window, anchor)
}

fn probe_dump(windows: &Path, path: &Path) -> Result<ReportedDump, DumpStatus> {
    let mut relative = path.components();
    for root in windows.components() {
        if !relative
            .next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
        {
            return Err(DumpStatus::Unverified);
        }
    }
    if !relative.clone().all(
        |part| matches!(part, Component::Normal(name) if !name.to_string_lossy().contains(':')),
    ) || !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"))
    {
        return Err(DumpStatus::Unverified);
    }
    let parts: Vec<_> = relative.clone().collect();
    let allowed = matches!(parts.as_slice(), [name] if name.as_os_str().eq_ignore_ascii_case("MEMORY.DMP"))
        || matches!(parts.as_slice(), [folder, _] if folder.as_os_str().eq_ignore_ascii_case("Minidump"));
    if !allowed {
        return Err(DumpStatus::Unverified);
    }
    let mut current = windows.to_owned();
    let mut relative = relative.peekable();
    while let Some(part) = relative.next() {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(info) if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {
                if relative.peek().is_none() {
                    if !info.is_file() {
                        return Err(DumpStatus::Unverified);
                    }
                    let file = fs::File::options()
                        .read(true)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(&current)
                        .map_err(dump_io_status)?;
                    let checked = file.metadata().map_err(dump_io_status)?;
                    if !checked.is_file()
                        || checked.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    {
                        return Err(DumpStatus::Unverified);
                    }
                    return Ok(ReportedDump {
                        path: current,
                        bytes: checked.len(),
                        modified: checked.modified().map_err(dump_io_status)?,
                    });
                }
                if !info.is_dir() {
                    return Err(DumpStatus::Unverified);
                }
            }
            Err(error) => return Err(dump_io_status(error)),
            _ => return Err(DumpStatus::Unverified),
        }
    }
    Err(DumpStatus::Unverified)
}

fn dump_io_status(error: io::Error) -> DumpStatus {
    match error.kind() {
        io::ErrorKind::NotFound => DumpStatus::Missing,
        io::ErrorKind::PermissionDenied => DumpStatus::AccessDenied,
        _ => DumpStatus::Unavailable,
    }
}

fn visit(filter: &str, limit: usize, read: impl FnMut(events::Event) -> bool) -> io::Result<bool> {
    let availability = events::visit(
        Channel::System.label(),
        &format!(
            "*[System[TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 2592000000] and ({filter})]]"
        ),
        &FIELDS,
        limit,
        read,
    )?;
    Ok(availability != Availability::Complete)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::FileTimes;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "te-reported-dump-{}-{}",
                std::process::id(),
                OffsetDateTime::now_utc().unix_timestamp_nanos()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn report(record: u64, time: OffsetDateTime) -> Crash {
        Crash {
            key: EventKey { record, time },
            source: Source::BugcheckReport,
            code: Some(0x9f),
            dump: DumpStatus::Unknown,
            nearby: Vec::new(),
            related: None,
        }
    }

    fn set_modified(path: &Path, time: OffsetDateTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(time.into()))
            .unwrap();
    }

    #[test]
    fn reported_dump_rejects_an_older_claim_to_the_same_path_and_checks_time() {
        let root = Fixture::new();
        let time = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let earlier = report(10, time - Duration::minutes(1));
        let later = report(20, time);
        let path = root.0.join("MEMORY.DMP");
        let paths = [
            (earlier.key, root.0.join("memory.dmp")),
            (later.key, path.clone()),
        ];
        fs::write(&path, b"metadata fixture").unwrap();
        set_modified(&path, earlier.key.time);
        assert!(match_reported_dump(Some(&root.0), &earlier, &paths[..1]).is_ok());
        assert!(matches!(
            match_reported_dump(Some(&root.0), &earlier, &paths),
            Err(DumpStatus::Unverified)
        ));
        assert!(match_reported_dump(Some(&root.0), &later, &paths).is_ok());

        set_modified(&path, time - Duration::minutes(31));
        assert!(matches!(
            match_reported_dump(Some(&root.0), &later, &paths),
            Err(DumpStatus::Unverified)
        ));
        set_modified(&path, time + Duration::minutes(6));
        assert!(matches!(
            match_reported_dump(Some(&root.0), &later, &paths),
            Err(DumpStatus::Unverified)
        ));
    }

    #[test]
    fn reported_minidump_is_revalidated_after_selection() {
        let root = Fixture::new();
        let time = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let crash = report(10, time);
        let folder = root.0.join("Minidump");
        let path = folder.join("example.dmp");
        let paths = [(crash.key, path.clone())];
        assert!(matches!(
            match_reported_dump(Some(&root.0), &crash, &paths),
            Err(DumpStatus::Missing)
        ));
        fs::create_dir(&folder).unwrap();
        fs::write(&path, b"metadata fixture").unwrap();
        set_modified(&path, time);
        let dump = match_reported_dump(Some(&root.0), &crash, &paths).unwrap();
        assert_eq!(dump.checked_path_in(&root.0).unwrap(), path);

        set_modified(&path, time + Duration::seconds(1));
        assert!(dump.checked_path_in(&root.0).is_err());
        fs::remove_file(&path).unwrap();
        assert_eq!(
            dump.checked_path_in(&root.0).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            probe_dump(&root.0, &path),
            Err(DumpStatus::Unverified)
        ));
        assert!(matches!(
            probe_dump(&root.0, &root.0.join("other.dmp")),
            Err(DumpStatus::Unverified)
        ));
    }

    #[test]
    #[ignore = "Reads this PC’s System log without changing it"]
    fn native_system_crash_history() {
        let history = super::collect()
            .expect("read the Windows System log")
            .history;
        assert!(history.crashes.len() <= optimizer_core::bugchecks::LIMIT);
        println!(
            "Crash and restart entries: {}. Partial: {}.",
            history.crashes.len(),
            history.partial
        );
        for crash in history.crashes {
            println!(
                "{} · stop code present: {}",
                crash.source.label(),
                crash.code.is_some()
            );
        }
    }

    #[test]
    #[ignore = "Reads selected restart context and checks local debugger registration"]
    fn native_selected_restart_context() {
        let result = collect().unwrap();
        println!(
            "Local CDB resolves: {}. Readable matching dumps: {}.",
            crate::desktop_tools::console_debugger_available(),
            result.dumps.len()
        );
        let Some(crash) = result.history.crashes.first() else {
            return;
        };
        let timeline = incident_context(crash.anchor()).unwrap();
        assert_eq!(timeline.anchor, Some(crash.anchor()));
        println!(
            "{} · {}. {} context events.",
            crash.kind_label(),
            crash.dump.label(),
            timeline.events.len()
        );
        for source in timeline.coverage {
            println!(
                "{}: {} ({})",
                source.category.label(),
                source.availability.label(),
                source.count
            );
        }
    }
}
