use crate::bugchecks::{EventKey, explanation};
use serde::Serialize;
use std::{collections::BTreeMap, io};
use time::{Duration, OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Window {
    #[serde(with = "time::serde::rfc3339")]
    start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    end: OffsetDateTime,
}

impl Window {
    pub fn new(start: OffsetDateTime, end: OffsetDateTime) -> io::Result<Self> {
        if start >= end || end - start > Duration::days(7) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose a time window longer than zero and no longer than seven days.",
            ));
        }
        Ok(Self {
            start: start.to_offset(UtcOffset::UTC),
            end: end.to_offset(UtcOffset::UTC),
        })
    }

    pub fn start(self) -> OffsetDateTime {
        self.start
    }
    pub fn end(self) -> OffsetDateTime {
        self.end
    }

    pub fn contains(self, time: OffsetDateTime) -> bool {
        (self.start..=self.end).contains(&time)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Channel {
    Application,
    System,
    PnpConfiguration,
}

impl Channel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Application => "Application",
            Self::System => "System",
            Self::PnpConfiguration => "Microsoft-Windows-Kernel-PnP/Configuration",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    AppCrashes,
    Hardware,
    Storage,
    Restarts,
    Updates,
    DriverUpdates,
    RestartContext,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Self::AppCrashes => "Application crashes",
            Self::Hardware => "Hardware",
            Self::Storage => "Storage",
            Self::Restarts => "Restarts and bugchecks",
            Self::Updates => "Windows Update",
            Self::DriverUpdates => "Driver updates",
            Self::RestartContext => "Power and dump events",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Complete,
    Limited,
    Partial,
    Unavailable,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "Query completed",
            Self::Limited => "Showing newest matches up to the collection limit",
            Self::Partial => "Some Windows events could not be read",
            Self::Unavailable => "Windows event source unavailable",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Coverage {
    pub category: Category,
    pub availability: Availability,
    pub count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ImageName(String);

impl ImageName {
    /// Extract only a basename already supplied as a discrete event field.
    pub fn parse(value: &str) -> Option<Self> {
        let (_, extension) = value.rsplit_once('.')?;
        if value.len() > 96
            || value.trim() != value
            || !value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" ._-+".contains(&byte))
            || !["exe", "dll", "sys", "ocx", "cpl"]
                .iter()
                .any(|ext| extension.eq_ignore_ascii_case(ext))
        {
            return None;
        }
        Some(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn update_kb(title: &str) -> Option<u32> {
    title[..title.floor_char_boundary(512)]
        .split(|character: char| !character.is_ascii_alphanumeric())
        .find_map(|token| {
            let digits = token.strip_prefix("KB")?;
            if !(4..=8).contains(&digits.len()) || !digits.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            digits.parse().ok()
        })
}

#[derive(Clone, Debug, Serialize)]
pub struct DriverUpdate {
    package: Option<String>,
    version: Option<String>,
    publisher: Option<String>,
}

impl DriverUpdate {
    pub fn from_fields(
        package: Option<&str>,
        version: Option<&str>,
        publisher: Option<&str>,
    ) -> Self {
        let package = package.filter(|value| {
            let Some((name, extension)) = value.rsplit_once('.') else {
                return false;
            };
            !name.is_empty()
                && value.len() <= 96
                && extension.eq_ignore_ascii_case("inf")
                && value.as_bytes()[0].is_ascii_alphanumeric()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        });
        let version = version.filter(|value| {
            if value.len() > 43 {
                return false;
            }
            let mut parts = value.split('.');
            (2..=4).contains(&parts.clone().count())
                && parts.all(|part| {
                    !part.is_empty()
                        && part.bytes().all(|b| b.is_ascii_digit())
                        && part.parse::<u32>().is_ok()
                })
        });
        let publisher = publisher.filter(|value| {
            value.len() <= 96
                && value.trim() == *value
                && value
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" .,_-+()&".contains(&b))
        });
        Self {
            package: package.map(str::to_owned),
            version: version.map(str::to_owned),
            publisher: publisher.map(str::to_owned),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Detail {
    ApplicationCrash {
        application: Option<ImageName>,
        module: Option<ImageName>,
        exception_code: Option<u32>,
    },
    Hardware,
    Storage {
        description: &'static str,
    },
    Startup,
    PowerContext {
        description: &'static str,
    },
    UnexpectedRestart {
        code: Option<u32>,
    },
    BugcheckReport {
        code: Option<u32>,
    },
    Update {
        installed: bool,
        kb: Option<u32>,
        error: Option<u32>,
    },
    DriverUpdate {
        driver: DriverUpdate,
    },
}

impl Detail {
    pub fn summary(&self) -> String {
        match self {
            Self::ApplicationCrash {
                application,
                module,
                exception_code,
            } => {
                let app = application.as_ref().map_or("Application", |value| &value.0);
                let mut summary = format!("{app} crashed");
                if let Some(module) = module {
                    summary.push_str(&format!(" · Windows listed module {}", module.0));
                }
                if let Some(code) = exception_code {
                    summary.push_str(&format!(" · Exception 0x{code:08X}"));
                }
                summary
            }
            Self::Hardware => "Windows recorded a hardware event".into(),
            Self::Storage { description } => (*description).into(),
            Self::Startup => "Windows started".into(),
            Self::PowerContext { description } => (*description).into(),
            Self::UnexpectedRestart { code: None } => {
                "Unexpected restart without a recorded stop code".into()
            }
            Self::UnexpectedRestart { code: Some(code) }
            | Self::BugcheckReport { code: Some(code) } => {
                format!("Bugcheck 0x{code:08X} · {}", explanation(Some(*code)).0)
            }
            Self::BugcheckReport { code: None } => {
                "Windows recorded a bugcheck report with an unavailable stop code".into()
            }
            Self::Update {
                installed,
                kb,
                error,
            } => {
                let mut summary = if *installed {
                    "Windows Update installed".to_owned()
                } else {
                    "Windows Update installation failed".to_owned()
                };
                if let Some(kb) = kb {
                    summary.push_str(&format!(" · KB{kb}"));
                }
                if let Some(code) = error {
                    summary.push_str(&format!(" · Status 0x{code:08X}"));
                }
                summary
            }
            Self::DriverUpdate { driver } => {
                let mut summary = "Windows recorded a driver update".to_owned();
                for label in [&driver.publisher, &driver.package].into_iter().flatten() {
                    summary.push_str(" · ");
                    summary.push_str(label);
                }
                if let Some(version) = &driver.version {
                    summary.push_str(" · Version ");
                    summary.push_str(version);
                }
                summary
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Row {
    pub key: EventKey,
    pub channel: Channel,
    pub provider: &'static str,
    pub event_id: u16,
    pub level: Option<u8>,
    pub detail: Detail,
}

impl Row {
    pub fn citation(&self) -> String {
        format!(
            "{} · {} · Event {} · Record {}",
            self.channel.label(),
            self.provider,
            self.event_id,
            self.key.record
        )
    }
}

#[derive(Debug, Serialize)]
pub struct Timeline {
    pub window: Window,
    pub anchor: Option<EventKey>,
    pub coverage: Vec<Coverage>,
    pub events: Vec<Row>,
    pub what_changed: WhatChanged,
}

pub const NEARBY_UPDATE_HOURS: i64 = 6;

#[derive(Debug, Serialize)]
pub struct WhatChanged {
    nearby_hours: i64,
    pub crash_groups: Vec<CrashGroup>,
}

#[derive(Debug, Serialize)]
pub struct CrashGroup {
    pub application: ImageName,
    /// Application log record keys, oldest first.
    pub crashes: Vec<EventKey>,
    pub nearby_updates: Vec<NearbyUpdate>,
}

#[derive(Debug, Serialize)]
pub struct NearbyUpdate {
    pub event: EventKey,
    pub channel: Channel,
    /// Application log record used for the time comparison.
    pub nearest_crash: EventKey,
    /// Signed time from the nearest crash to the update. Positive values follow the crash.
    pub seconds_from_crash: i64,
}

impl NearbyUpdate {
    pub fn timing(&self) -> String {
        let seconds = self.seconds_from_crash.unsigned_abs();
        if seconds == 0 {
            return "At about the same time as a crash".into();
        }
        let duration = match seconds {
            1..=59 => format!("{seconds} s"),
            60..=3599 => format!("{} min", seconds / 60),
            _ => format!("{} h {} min", seconds / 3600, seconds % 3600 / 60),
        };
        let order = if self.seconds_from_crash < 0 {
            "before"
        } else {
            "after"
        };
        format!("{duration} {order} a crash")
    }
}

impl WhatChanged {
    fn from_events(events: &[Row]) -> Self {
        let mut applications = BTreeMap::<String, (ImageName, Vec<EventKey>)>::new();
        let mut updates = Vec::new();
        for row in events {
            match &row.detail {
                Detail::ApplicationCrash {
                    application: Some(app),
                    ..
                } => {
                    applications
                        .entry(app.as_str().to_ascii_lowercase())
                        .or_insert_with(|| (app.clone(), Vec::new()))
                        .1
                        .push(row.key);
                }
                Detail::Update { .. } | Detail::DriverUpdate { .. } => updates.push(row),
                _ => {}
            }
        }
        let mut crash_groups: Vec<_> = applications
            .into_values()
            .filter(|(_, crashes)| crashes.len() >= 2)
            .map(|(application, crashes)| {
                let mut nearby_updates: Vec<_> = updates
                    .iter()
                    .filter_map(|row| {
                        let nearest_crash = *crashes
                            .iter()
                            .min_by_key(|key| (row.key.time - key.time).abs())?;
                        let elapsed = row.key.time - nearest_crash.time;
                        (elapsed.abs() <= Duration::hours(NEARBY_UPDATE_HOURS)).then(|| {
                            NearbyUpdate {
                                event: row.key,
                                channel: row.channel,
                                nearest_crash,
                                seconds_from_crash: elapsed.whole_seconds(),
                            }
                        })
                    })
                    .collect();
                nearby_updates.sort_by_key(|update| update.seconds_from_crash.unsigned_abs());
                CrashGroup {
                    application,
                    crashes,
                    nearby_updates,
                }
            })
            .collect();
        crash_groups
            .sort_by_key(|group| std::cmp::Reverse(group.crashes.last().map(|key| key.time)));
        Self {
            nearby_hours: NEARBY_UPDATE_HOURS,
            crash_groups,
        }
    }
}

impl Timeline {
    pub fn new(
        window: Window,
        anchor: Option<EventKey>,
        coverage: Vec<Coverage>,
        mut events: Vec<Row>,
    ) -> Self {
        events.sort_unstable_by_key(|row| (row.key.time, row.channel, row.key.record));
        Self {
            window,
            anchor: anchor.filter(|key| window.contains(key.time)),
            coverage,
            what_changed: WhatChanged::from_events(&events),
            events,
        }
    }

    pub fn related_updates<'a>(
        &'a self,
        group: &'a CrashGroup,
    ) -> impl Iterator<Item = (&'a NearbyUpdate, &'a Row)> {
        group.nearby_updates.iter().filter_map(|update| {
            let lookup = (update.event.time, update.channel, update.event.record);
            let index = self
                .events
                .binary_search_by_key(&lookup, |row| (row.key.time, row.channel, row.key.record))
                .ok()?;
            Some((update, &self.events[index]))
        })
    }

    pub fn text(&self) -> Result<String, time::error::Format> {
        let mut text = format!(
            "## Incident timeline\n\nUTC window {} to {}.\n\n",
            self.window.start.format(&Rfc3339)?,
            self.window.end.format(&Rfc3339)?
        );
        if let Some(anchor) = &self.anchor {
            text.push_str(&format!(
                "Selected restart record {} at {} (UTC).\n\n",
                anchor.record,
                anchor.time.format(&Rfc3339)?
            ));
        }
        for source in &self.coverage {
            text.push_str(&format!(
                "- {} · {} events · {}\n",
                source.category.label(),
                source.count,
                source.availability.label()
            ));
        }
        text.push_str(&format!("\n### What Changed?\n\nApplications are grouped by reported program name. Updates are included within {NEARBY_UPDATE_HOURS} hours of a crash in the group. Timing can guide investigation and needs separate evidence to establish a cause.\n"));
        if self.what_changed.crash_groups.is_empty() {
            text.push_str("\nNo repeated app crashes with identifiable program names in the collected records.\n");
        }
        for group in &self.what_changed.crash_groups {
            let first = group.crashes[0].time.format(&Rfc3339)?;
            let last = group.crashes[group.crashes.len() - 1]
                .time
                .format(&Rfc3339)?;
            text.push_str(&format!(
                "\n- {} · {} crashes · {first} to {last} (UTC)\n",
                group.application.as_str(),
                group.crashes.len()
            ));
            for (update, row) in self.related_updates(group) {
                text.push_str(&format!(
                    "  - {} · {} · {} · {} · Application crash record {}\n",
                    row.key.time.format(&Rfc3339)?,
                    row.detail.summary(),
                    update.timing(),
                    row.citation(),
                    update.nearest_crash.record
                ));
            }
        }
        text.push_str("\n### Event records\n\nTimestamps show when Windows logged each event.\n");
        for row in &self.events {
            text.push_str(&format!(
                "- {} · {} · {}\n",
                row.key.time.format(&Rfc3339)?,
                row.detail.summary(),
                row.citation()
            ));
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IncidentExport, ScanRecord};
    use std::{fs::File, io::Read};

    #[test]
    fn timeline_zip_preserves_the_preview_and_omits_raw_event_fields() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(30);
        let window = Window::new(now - Duration::hours(7), now).unwrap();
        assert!(Window::new(now, now).is_err());
        assert!(Window::new(now - Duration::days(8), now).is_err());
        assert!(!window.contains(now + Duration::seconds(1)));
        let key = EventKey {
            record: 51,
            time: now - Duration::minutes(2),
        };
        let crash = |name, record, time| Row {
            key: EventKey { record, time },
            provider: "Application Error",
            channel: Channel::Application,
            event_id: 1000,
            level: Some(2),
            detail: Detail::ApplicationCrash {
                application: ImageName::parse(name),
                module: ImageName::parse(r"C:\Users\PrivateName\opaque.dll"),
                exception_code: Some(0xc0000005),
            },
        };
        let first_crash = key.time - Duration::minutes(10);
        let boundary = first_crash - Duration::hours(NEARBY_UPDATE_HOURS);
        let update = |record, time| Row {
            key: EventKey { record, time },
            provider: "Microsoft-Windows-WindowsUpdateClient",
            channel: Channel::System,
            event_id: 19,
            level: Some(4),
            detail: Detail::Update {
                installed: true,
                kb: Some(5_055_523),
                error: None,
            },
        };
        let timeline = Timeline::new(
            window,
            Some(key),
            vec![Coverage {
                category: Category::AppCrashes,
                availability: Availability::Partial,
                count: 4,
            }],
            vec![
                crash("EXAMPLE.EXE", 51, key.time),
                update(52, boundary),
                update(53, boundary - Duration::milliseconds(1)),
                Row {
                    key: EventKey {
                        record: 52,
                        time: key.time + Duration::minutes(1),
                    },
                    channel: Channel::PnpConfiguration,
                    provider: "Microsoft-Windows-Kernel-PnP",
                    event_id: 400,
                    level: Some(4),
                    detail: Detail::DriverUpdate {
                        driver: DriverUpdate::from_fields(
                            Some("oem19.inf"),
                            Some("10.0.0.1"),
                            Some("Fixture Hardware, Inc."),
                        ),
                    },
                },
                crash("example.exe", 49, first_crash),
                crash("single.exe", 50, key.time),
                crash(r"C:\Users\PrivateName\another.exe", 54, key.time),
            ],
        );
        let [group] = timeline.what_changed.crash_groups.as_slice() else {
            panic!("expected one repeated application")
        };
        assert_eq!(group.application.as_str(), "example.exe");
        assert_eq!(
            group
                .crashes
                .iter()
                .map(|key| key.record)
                .collect::<Vec<_>>(),
            [49, 51]
        );
        let updates: Vec<_> = timeline.related_updates(group).collect();
        let [(first, driver), (second, windows)] = updates.as_slice() else {
            panic!("expected both update types")
        };
        assert_eq!(
            (
                first.seconds_from_crash,
                first.nearest_crash.record,
                driver.channel
            ),
            (60, 51, Channel::PnpConfiguration)
        );
        assert_eq!(
            (
                second.seconds_from_crash,
                second.nearest_crash.record,
                windows.channel
            ),
            (-21_600, 49, Channel::System)
        );
        let directory = tempfile::tempdir().unwrap();
        for (name, scan) in [
            ("full.zip", Some(ScanRecord::started())),
            ("timeline.zip", None),
        ] {
            let export = IncidentExport::from_timeline(scan.as_ref(), &timeline).unwrap();
            let path = directory.path().join(name);
            export.save_new(&path).unwrap();
            let mut zip = zip::ZipArchive::new(File::open(path).unwrap()).unwrap();
            assert_eq!(zip.index_for_name("scan.jsonl").is_some(), scan.is_some());
            let mut json = String::new();
            zip.by_name("timeline.json")
                .unwrap()
                .read_to_string(&mut json)
                .unwrap();
            assert_eq!(Some(json.as_str()), export.timeline.as_deref());
            assert!(!json.contains("PrivateName"));
            assert!(json.contains("example.exe"));
            let structured: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(structured["what_changed"]["nearby_hours"], 6);
            assert_eq!(
                structured["what_changed"]["crash_groups"][0]["nearby_updates"][0]["channel"],
                "PnpConfiguration"
            );
            assert!(export.summary.contains("What Changed?"));
            assert!(export.summary.contains("example.exe · 2 crashes"));
            assert!(export.summary.contains("1 min after a crash"));
            assert!(export.summary.contains("6 h 0 min before a crash"));
            assert!(
                export
                    .summary
                    .contains("Fixture Hardware, Inc. · oem19.inf · Version 10.0.0.1")
            );
            assert!(export.summary.contains("Record 51"));
            assert!(export.summary.contains("0xC0000005"));
            assert!(
                export
                    .summary
                    .contains("Some Windows events could not be read")
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&export.manifest).unwrap()["schema_version"],
                9
            );
        }
    }

    #[test]
    fn app_and_update_fields_accept_only_bounded_evidence() {
        assert!(ImageName::parse("example.exe").is_some());
        assert!(ImageName::parse("C:/example.exe").is_none());
        assert!(ImageName::parse("my@account.dll").is_none());
        assert!(ImageName::parse("example.dmp").is_none());
        assert_eq!(update_kb("Windows update (KB5055523)"), Some(5_055_523));
        assert_eq!(update_kb("KB5055523trailing"), None);
        let withheld = DriverUpdate::from_fields(
            Some(r"C:\Users\PrivateName\example.inf"),
            Some("1.2.3.4\nextra"),
            Some("[link](https://example.invalid)"),
        );
        assert!(
            withheld.package.is_none()
                && withheld.version.is_none()
                && withheld.publisher.is_none()
        );
        let safe = DriverUpdate::from_fields(
            Some("oem19.inf"),
            Some("10.0.0.1"),
            Some("Fixture Hardware, Inc."),
        );
        assert_eq!(safe.package.as_deref(), Some("oem19.inf"));
        assert_eq!(safe.version.as_deref(), Some("10.0.0.1"));
        assert_eq!(safe.publisher.as_deref(), Some("Fixture Hardware, Inc."));
    }
}
