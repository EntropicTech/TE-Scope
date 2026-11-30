//! An allowlisted, one-shot timeline from the local Windows event logs.

use crate::{
    events::{self, Event},
    storage_events,
};
use optimizer_core::{
    STORAGE_EVENT_LIMIT,
    bugchecks::{EventKey, wer_code},
    timeline::{
        Availability, Category, Channel, Coverage, Detail, DriverUpdate, ImageName, Row, Timeline,
        Window, update_kb,
    },
};
use std::io;

const LIMIT: usize = 50;
const APP_FIELDS: [&str; 3] = [
    "Event/EventData/Data[@Name='AppName']",
    "Event/EventData/Data[@Name='ModuleName']",
    "Event/EventData/Data[@Name='ExceptionCode']",
];
const UPDATE_FIELDS: [&str; 2] = [
    "Event/EventData/Data[@Name='updateTitle']",
    "Event/EventData/Data[@Name='errorCode']",
];
const RESTART_FIELDS: [&str; 2] = [crate::bugchecks::FIELDS[0], crate::bugchecks::FIELDS[1]];
const DRIVER_PROVIDER: &str = "Microsoft-Windows-Kernel-PnP";
const DRIVER_UPDATED: &str =
    " and EventData[Data[@Name='DeviceUpdated']=1 and Data[@Name='Status']=0]";
const DRIVER_FIELDS: [&str; 5] = [
    "Event/EventData/Data[@Name='DriverName']",
    "Event/EventData/Data[@Name='DriverVersion']",
    "Event/EventData/Data[@Name='DriverProvider']",
    "Event/EventData/Data[@Name='DeviceUpdated']",
    "Event/EventData/Data[@Name='Status']",
];

pub fn collect(window: Window, anchor: Option<EventKey>) -> io::Result<Timeline> {
    let time = events::window_predicate(window)?;
    let mut events = Vec::new();
    let mut coverage = Vec::new();
    for (category, channel, predicate, fields, data_filter) in [
        (
            Category::AppCrashes,
            Channel::Application,
            "Provider[@Name='Application Error'] and EventID=1000",
            &APP_FIELDS[..],
            "",
        ),
        (
            Category::Hardware,
            Channel::System,
            crate::bugchecks::HARDWARE,
            &[][..],
            "",
        ),
        (
            Category::Restarts,
            Channel::System,
            crate::bugchecks::CRASHES,
            &RESTART_FIELDS[..],
            "",
        ),
        (
            Category::Updates,
            Channel::System,
            "Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20)",
            &UPDATE_FIELDS[..],
            "",
        ),
        (
            Category::DriverUpdates,
            Channel::PnpConfiguration,
            "Provider[@Name='Microsoft-Windows-Kernel-PnP'] and EventID=400",
            &DRIVER_FIELDS[..],
            DRIVER_UPDATED,
        ),
    ] {
        let before = events.len();
        let selector = format!("*[System[{time} and ({predicate})]{data_filter}]");
        let availability = events::visit(channel.label(), &selector, fields, LIMIT, |event| {
            if !window.contains(event.key.time) {
                return true;
            }
            let Some(row) = decode(channel, event) else {
                return false;
            };
            events.push(row);
            true
        })
        .unwrap_or(Availability::Unavailable);
        coverage.push(Coverage {
            category,
            availability,
            count: events.len() - before,
        });
    }
    let before = events.len();
    let availability = match storage_events::collect_matching(&time) {
        Ok(storage) => {
            let limited = storage.events.len() >= STORAGE_EVENT_LIMIT;
            for event in storage.events {
                if let Some(provider) =
                    storage_events::canonical_provider(&event.provider, event.event_id)
                    && window.contains(event.occurred_at)
                {
                    events.push(Row {
                        key: EventKey {
                            record: event.record_id,
                            time: event.occurred_at,
                        },
                        channel: Channel::System,
                        provider,
                        event_id: event.event_id,
                        level: event.level,
                        detail: Detail::Storage {
                            description: event.description(),
                        },
                    });
                }
            }
            if limited {
                Availability::Limited
            } else if storage.partial {
                Availability::Partial
            } else {
                Availability::Complete
            }
        }
        Err(_) => Availability::Unavailable,
    };
    coverage.push(Coverage {
        category: Category::Storage,
        availability,
        count: events.len() - before,
    });
    Ok(Timeline::new(window, anchor, coverage, events))
}

pub fn collect_restart_context(window: Window, anchor: EventKey) -> io::Result<Timeline> {
    let mut timeline = collect(window, Some(anchor))?;
    let before = timeline.events.len();
    let time = events::window_predicate(window)?;
    let activity = "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=42 or EventID=107)) or (Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1) or (Provider[@Name='volmgr'] and (EventID=46 or EventID=161))";
    let availability = events::visit(
        Channel::System.label(),
        &format!("*[System[{time} and ({activity})]]"),
        &[],
        40,
        |event| {
            let (provider, description) = match (event.provider.as_str(), event.id) {
                ("Microsoft-Windows-Kernel-Power", 42) => {
                    ("Microsoft-Windows-Kernel-Power", "Windows entered sleep")
                }
                ("Microsoft-Windows-Kernel-Power", 107) => (
                    "Microsoft-Windows-Kernel-Power",
                    "Windows resumed from sleep",
                ),
                ("Microsoft-Windows-Power-Troubleshooter", 1) => (
                    "Microsoft-Windows-Power-Troubleshooter",
                    "Windows recorded a wake event",
                ),
                ("volmgr", 46) => ("volmgr", "Crash dump initialization failed"),
                ("volmgr", 161) => ("volmgr", "Windows recorded a dump creation failure"),
                _ => return false,
            };
            if window.contains(event.key.time) {
                timeline.events.push(Row {
                    key: event.key,
                    channel: Channel::System,
                    provider,
                    event_id: event.id,
                    level: event.level,
                    detail: Detail::PowerContext { description },
                });
            }
            true
        },
    )
    .unwrap_or(Availability::Unavailable);
    timeline.coverage.push(Coverage {
        category: Category::RestartContext,
        availability,
        count: timeline.events.len() - before,
    });
    Ok(Timeline::new(
        window,
        Some(anchor),
        timeline.coverage,
        timeline.events,
    ))
}

fn decode(channel: Channel, event: Event) -> Option<Row> {
    let (provider, detail) = match (channel, event.provider.as_str(), event.id) {
        (Channel::Application, "Application Error", 1000) => (
            "Application Error",
            Detail::ApplicationCrash {
                application: event.text(0).and_then(ImageName::parse),
                module: event.text(1).and_then(ImageName::parse),
                exception_code: event.number(2, 16),
            },
        ),
        (Channel::System, "Microsoft-Windows-WHEA-Logger", 1 | 17..=20 | 46 | 47) => {
            ("Microsoft-Windows-WHEA-Logger", Detail::Hardware)
        }
        (Channel::System, "Microsoft-Windows-Kernel-General", 12) => {
            ("Microsoft-Windows-Kernel-General", Detail::Startup)
        }
        (Channel::System, "Microsoft-Windows-Kernel-Power", 41) => (
            "Microsoft-Windows-Kernel-Power",
            Detail::UnexpectedRestart {
                code: event.number(0, 10).filter(|&code| code != 0),
            },
        ),
        (Channel::System, "Microsoft-Windows-WER-SystemErrorReporting", 1001) => (
            "Microsoft-Windows-WER-SystemErrorReporting",
            Detail::BugcheckReport {
                code: event.text(1).and_then(wer_code),
            },
        ),
        (Channel::System, "Microsoft-Windows-WindowsUpdateClient", 19 | 20) => (
            "Microsoft-Windows-WindowsUpdateClient",
            Detail::Update {
                installed: event.id == 19,
                kb: event.text(0).and_then(update_kb),
                error: event.number(1, 10),
            },
        ),
        (Channel::PnpConfiguration, DRIVER_PROVIDER, 400)
            if event.flag(3) == Some(true) && event.number(4, 10) == Some(0) =>
        {
            (
                DRIVER_PROVIDER,
                Detail::DriverUpdate {
                    driver: DriverUpdate::from_fields(event.text(0), event.text(1), event.text(2)),
                },
            )
        }
        _ => return None,
    };
    Some(Row {
        key: event.key,
        channel,
        provider,
        event_id: event.id,
        level: event.level,
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Duration, OffsetDateTime};

    #[test]
    #[ignore = "Reads real Windows event logs without changing them"]
    fn native_incident_timeline() {
        let now = OffsetDateTime::now_utc();
        let window = Window::new(now - Duration::days(7), now).unwrap();
        let timeline = collect(window, None).unwrap();
        assert_eq!(timeline.coverage.len(), 6);
        for source in &timeline.coverage {
            println!(
                "{} · {:?} · {} events",
                source.category.label(),
                source.availability,
                source.count
            );
            if source.category != Category::DriverUpdates {
                assert_ne!(source.availability, Availability::Unavailable);
            }
        }
        assert!(
            timeline
                .events
                .iter()
                .all(|row| window.contains(row.key.time))
        );
        assert!(timeline.events.is_sorted_by_key(|row| row.key.time));
        println!("{} event rows", timeline.events.len());
        if let Some(boot) = timeline.events.iter().find(|row| {
            matches!(
                row.detail,
                Detail::UnexpectedRestart { .. } | Detail::BugcheckReport { .. }
            )
        }) {
            let key = boot.key;
            let span = Window::new(
                key.time - Duration::hours(2),
                key.time + Duration::minutes(30),
            )
            .unwrap();
            let nearby = collect(span, Some(key)).unwrap();
            assert!(
                nearby
                    .events
                    .iter()
                    .any(|row| row.key == key && row.channel == Channel::System)
            );
            assert!(nearby.events.iter().all(|row| span.contains(row.key.time)));
            let scan = crate::state_directory().ok().and_then(|path| {
                optimizer_core::ScanRecord::read(&path.join(crate::SCAN_RECORD)).ok()
            });
            let bundle =
                optimizer_core::IncidentExport::from_timeline(scan.as_ref(), &nearby).unwrap();
            assert!(bundle.summary.contains(&boot.citation()));
            assert!(
                bundle
                    .timeline
                    .as_deref()
                    .is_some_and(|json| json.contains(&format!("\"record\": {}", key.record)))
            );
            println!(
                "Verified selected System record {} in {} window rows and the ZIP preview. Scan snapshot present: {}.",
                key.record,
                nearby.events.len(),
                scan.is_some()
            );
        }
    }
}
