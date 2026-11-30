//! Local, one-shot Windows startup inventory. Display data stays in the dashboard.

mod registry;
mod tasks;

use crate::{events, known_folder};
use optimizer_core::timeline::{Availability, Window};
use std::ptr;
use std::{collections::BTreeMap, fs, io, path::Path};
use time::{Duration, OffsetDateTime};
use windows_sys::{
    Win32::UI::{
        Shell::{FOLDERID_CommonStartup, FOLDERID_Startup, ShellExecuteW},
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
    core::w,
};

pub use tasks::{TaskChange, TaskTarget};

const TIMING_CHANNEL: &str = "Microsoft-Windows-Diagnostics-Performance/Operational";
const TIMING_LIMIT: usize = 128;
const TIMING_FIELDS: [&str; 3] = [
    "Event/EventData/Data[@Name='Path']",
    "Event/EventData/Data[@Name='TotalTime']",
    "Event/EventData/Data[@Name='DegradationTime']",
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Source {
    Registry,
    Folder,
    Task,
}

impl Source {
    pub const ALL: [Self; 3] = [Self::Registry, Self::Folder, Self::Task];

    pub fn label(self) -> &'static str {
        match self {
            Self::Registry => "Registry",
            Self::Folder => "Startup folders",
            Self::Task => "Scheduled tasks",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Enabled,
    Disabled,
    Configured,
    Unavailable,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Configured => "Configured",
            Self::Unavailable => "State unavailable",
        }
    }
}

#[derive(Debug)]
pub struct Entry {
    pub name: String,
    pub source: Source,
    pub location: String,
    pub trigger: &'static str,
    pub state: State,
    pub actions: Vec<String>,
    pub impact: Option<Impact>,
    pub task: Option<TaskInfo>,
    executable: Option<String>,
}

#[derive(Debug)]
pub struct TaskInfo {
    pub enabled: Option<bool>,
    pub startup_trigger_enabled: bool,
    pub description: Option<String>,
    can_change: bool,
}

impl Entry {
    pub fn executable_name(&self) -> Option<&str> {
        Path::new(self.executable.as_deref()?).file_name()?.to_str()
    }

    pub fn task_target(&self) -> Option<TaskTarget> {
        let info = self.task.as_ref()?;
        info.can_change
            .then(|| TaskTarget::new(self.location.clone(), !info.enabled.unwrap_or_default()))
    }
}

pub fn open_startup_apps() -> io::Result<()> {
    // The verb and Settings URI are fixed NUL-terminated strings. No entry data
    // is passed to the shell, and all optional arguments are null.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            w!("open"),
            w!("ms-settings:startupapps"),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(io::Error::other(
            "Could not open Windows Startup Apps settings.",
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Impact {
    pub total_ms: u32,
    pub added_ms: u32,
    pub logged_at: OffsetDateTime,
    pub record: u64,
}

#[derive(Debug)]
pub enum Coverage {
    Complete,
    Partial,
    Limited,
    Unavailable(String),
}

impl Coverage {
    pub fn label(&self) -> &str {
        match self {
            Self::Complete => "Query completed",
            Self::Partial => "Some records or details could not be read",
            Self::Limited => "Showing newest records up to the collection limit",
            Self::Unavailable(reason) => reason,
        }
    }
}

#[derive(Debug)]
pub struct SourceReport {
    pub location: String,
    pub count: usize,
    pub coverage: Coverage,
}

#[derive(Debug)]
pub struct Inventory {
    pub collected_at: OffsetDateTime,
    pub entries: Vec<Entry>,
    pub sources: Vec<SourceReport>,
    pub timing: SourceReport,
}

pub fn collect() -> Inventory {
    let collected_at = OffsetDateTime::now_utc();
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    registry::collect(&mut entries, &mut sources);
    for (folder, scope) in [
        (FOLDERID_Startup, "Current user"),
        (FOLDERID_CommonStartup, "All users"),
    ] {
        let before = entries.len();
        let label = format!("{scope} Startup folder");
        let (location, coverage) = match known_folder(&folder) {
            Ok(path) => (
                format!("{label} · {}", path.display()),
                inventory_coverage(read_folder(&path, scope, &mut entries)),
            ),
            Err(error) => (label, Coverage::Unavailable(error.to_string())),
        };
        sources.push(SourceReport {
            location,
            count: entries.len() - before,
            coverage,
        });
    }
    let before = entries.len();
    let coverage = inventory_coverage(tasks::collect(&mut entries));
    sources.push(SourceReport {
        location: "Task Scheduler · boot and sign-in triggers".into(),
        count: entries.len() - before,
        coverage,
    });
    let timing = attach_timings(collected_at, &mut entries);
    entries.sort_by_cached_key(|entry| (entry.source, entry.name.to_ascii_lowercase()));
    Inventory {
        collected_at,
        entries,
        sources,
        timing,
    }
}

fn inventory_coverage(result: io::Result<bool>) -> Coverage {
    match result {
        Ok(true) => Coverage::Complete,
        Ok(false) => Coverage::Partial,
        Err(error) => Coverage::Unavailable(error.to_string()),
    }
}

fn read_folder(path: &Path, scope: &'static str, entries: &mut Vec<Entry>) -> io::Result<bool> {
    let directory = match fs::read_dir(path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    let mut complete = true;
    for item in directory {
        let result = item.and_then(|item| Ok((item.file_type()?, item)));
        let (kind, item) = match result {
            Ok(item) => item,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        if kind.is_dir() || item.file_name().eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let path = item.path();
        let name = item.file_name();
        let location = path.to_string_lossy().into_owned();
        let (state, known) = registry::folder_state(scope == "All users", &name);
        complete &= known;
        entries.push(Entry {
            name: name.to_string_lossy().into_owned(),
            source: Source::Folder,
            state,
            trigger: if scope == "All users" {
                "All users · sign-in"
            } else {
                "Current user · sign-in"
            },
            actions: vec![],
            impact: None,
            task: None,
            executable: executable_path(&location),
            location,
        });
    }
    Ok(complete)
}

fn attach_timings(now: OffsetDateTime, entries: &mut [Entry]) -> SourceReport {
    let mut timings = BTreeMap::new();
    let coverage = (|| {
        let window = Window::new(now - Duration::days(7), now)?;
        let time = events::window_predicate(window)?;
        let selector = format!(
            "*[System[{time} and Provider[@Name='Microsoft-Windows-Diagnostics-Performance'] and EventID=101]]"
        );
        events::visit(
            TIMING_CHANNEL,
            &selector,
            &TIMING_FIELDS,
            TIMING_LIMIT,
            |event| {
                if !window.contains(event.key.time)
                    || event.id != 101
                    || event.provider != "Microsoft-Windows-Diagnostics-Performance"
                {
                    return false;
                }
                let impact =
                    event
                        .number(1, 10)
                        .zip(event.number(2, 10))
                        .and_then(|(total, added)| {
                            impact(total, added, event.key.time, event.key.record)
                        });
                let Some(impact) = impact else { return false };
                if let Some(path) = event.text(0).and_then(executable_path) {
                    timings.entry(path).or_insert(impact);
                }
                true
            },
        )
    })();
    for entry in entries.iter_mut() {
        entry.impact = entry
            .executable
            .as_ref()
            .and_then(|path| timings.get(path).copied());
    }
    SourceReport {
        location: "Windows startup timing · Diagnostics-Performance event 101 · last 7 days".into(),
        count: entries
            .iter()
            .filter(|entry| entry.impact.is_some())
            .count(),
        coverage: match coverage {
            Ok(Availability::Complete) => Coverage::Complete,
            Ok(Availability::Limited) => Coverage::Limited,
            Ok(Availability::Partial) => Coverage::Partial,
            Ok(Availability::Unavailable) => {
                Coverage::Unavailable("Windows startup timing log unavailable".into())
            }
            Err(error) => Coverage::Unavailable(error.to_string()),
        },
    }
}

fn impact(total_ms: u32, added_ms: u32, logged_at: OffsetDateTime, record: u64) -> Option<Impact> {
    (added_ms <= total_ms).then_some(Impact {
        total_ms,
        added_ms,
        logged_at,
        record,
    })
}

fn executable_path(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let path = Path::new(value);
    (bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\' | b'/'))
        && !value.contains(['\0', '"'])
        && path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe")))
    .then(|| value.replace('/', "\\").to_ascii_lowercase())
}

fn command_executable(command: &str) -> Option<String> {
    let command = command.trim_start();
    let target = match command.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?.0,
        None => command.split_whitespace().next()?,
    };
    executable_path(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Reads this Windows account's startup registry, folders, tasks, and event log"]
    fn native_startup_inventory() {
        let inventory = collect();
        assert_eq!(inventory.sources.len(), 9);
        assert_eq!(
            inventory
                .sources
                .iter()
                .map(|source| source.count)
                .sum::<usize>(),
            inventory.entries.len()
        );
        for kind in Source::ALL {
            let rows: Vec<_> = inventory
                .entries
                .iter()
                .filter(|entry| entry.source == kind)
                .collect();
            assert!(rows.iter().all(|entry| !entry.location.is_empty()));
            println!(
                "{} · {} entries · {} enabled · {} disabled · {} configured",
                kind.label(),
                rows.len(),
                rows.iter()
                    .filter(|entry| entry.state == State::Enabled)
                    .count(),
                rows.iter()
                    .filter(|entry| entry.state == State::Disabled)
                    .count(),
                rows.iter()
                    .filter(|entry| entry.state == State::Configured)
                    .count()
            );
        }
        for source in &inventory.sources {
            println!("{} entries · {:?}", source.count, source.coverage);
        }
        println!(
            "Startup timing · {} matches · {:?}",
            inventory.timing.count, inventory.timing.coverage
        );
    }

    #[test]
    fn startup_timings_require_a_known_full_executable_path_and_valid_milliseconds() {
        assert_eq!(
            command_executable(r#""C:\App Folder\Tool.exe" --login"#).as_deref(),
            Some(r"c:\app folder\tool.exe")
        );
        assert_eq!(
            command_executable("C:/Apps/Tool.EXE --login").as_deref(),
            Some(r"c:\apps\tool.exe")
        );
        assert!(command_executable(r"C:\App Folder\Tool.exe --login").is_none());
        assert!(command_executable("tool.exe --login").is_none());
        assert!(executable_path(r"\\host\share\tool.exe").is_none());
        assert!(impact(5, 6, OffsetDateTime::UNIX_EPOCH, 1).is_none());
        assert_eq!(
            impact(5, 0, OffsetDateTime::UNIX_EPOCH, 1)
                .unwrap()
                .added_ms,
            0
        );
    }
}
