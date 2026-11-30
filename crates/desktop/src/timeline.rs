use crate::{jobs, theme};
use eframe::egui;
use optimizer_core::{
    bugchecks::{self, EventKey},
    timeline::{Availability, Channel, Detail, NEARBY_UPDATE_HOURS, Row, Timeline, Window},
};
use std::{collections::HashSet, io, sync::mpsc::Receiver};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

pub struct TimelineView {
    start: String,
    end: String,
    anchor: Option<EventKey>,
    job: Option<Receiver<io::Result<Timeline>>>,
    pub result: Option<Timeline>,
    message: Option<String>,
}

impl Default for TimelineView {
    fn default() -> Self {
        let now = OffsetDateTime::now_utc();
        Self {
            start: timestamp(now - Duration::days(1)),
            end: timestamp(now),
            anchor: None,
            job: None,
            result: None,
            message: None,
        }
    }
}

impl TimelineView {
    pub fn around_restart(&mut self, ctx: &egui::Context, anchor: EventKey) -> bool {
        if self.job.is_some() {
            self.message = Some("Wait for the current timeline collection to finish, then select the restart again.".into());
            return false;
        }
        self.start = timestamp(anchor.time - Duration::hours(2));
        self.end = timestamp((anchor.time + Duration::minutes(30)).min(OffsetDateTime::now_utc()));
        self.anchor = Some(anchor);
        self.collect(ctx);
        self.job.is_some()
    }

    pub fn poll(&mut self) {
        match jobs::poll(&mut self.job) {
            Some(Ok(result)) => {
                self.result = Some(result);
                self.message = None;
            }
            Some(Err(error)) => {
                self.message = Some(format!("Could not collect the incident timeline. {error}"))
            }
            None => {}
        }
    }

    fn collect(&mut self, ctx: &egui::Context) {
        let parse = |value: &str| {
            OffsetDateTime::parse(value.trim(), &Rfc3339).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Enter both times with a timezone, for example 2026-11-22T13:30:00-07:00.",
                )
            })
        };
        let window = parse(&self.start).and_then(|start| Window::new(start, parse(&self.end)?));
        let window = match window {
            Ok(window) => window,
            Err(error) => {
                self.message = Some(error.to_string());
                return;
            }
        };
        let anchor = self.anchor;
        match jobs::start(ctx, "collect-incident-timeline", move || {
            if let Some(anchor) = anchor {
                optimizer_windows::timeline::collect_restart_context(window, anchor)
            } else {
                optimizer_windows::timeline::collect(window, None)
            }
        }) {
            Ok(job) => {
                self.job = Some(job);
                self.message = None;
                self.result = None;
            }
            Err(error) => self.message = Some(error.to_string()),
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) -> bool {
        theme::title(ui, "Incident timeline");
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                for (label, duration) in [
                    ("Last hour", Duration::hours(1)),
                    ("Last 24 hours", Duration::days(1)),
                    ("Last 7 days", Duration::days(7)),
                ] {
                    if ui.button(label).clicked() {
                        let now = OffsetDateTime::now_utc();
                        self.start = timestamp(now - duration);
                        self.end = timestamp(now);
                        self.anchor = None;
                    }
                }
            });
            for (label, text) in [("From", &mut self.start), ("To", &mut self.end)] {
                ui.horizontal(|ui| {
                    ui.add_sized([36.0, 20.0], egui::Label::new(label));
                    if ui
                        .add_sized([275.0, 20.0], egui::TextEdit::singleline(text))
                        .changed()
                    {
                        self.anchor = None;
                    }
                });
            }
            ui.small(
                "Enter UTC or include a timezone offset. Each collection covers up to seven days.",
            );
            if ui.add(theme::primary(ui, "Collect timeline")).clicked() {
                self.collect(ui.ctx());
            }
        });
        if self.job.is_some() {
            theme::status(ui, "Reading Windows events…", theme::Tone::Accent);
        }
        if let Some(message) = &self.message {
            ui.label(message);
        }
        let Some(result) = &self.result else {
            return false;
        };
        ui.separator();
        theme::section(ui, format!("Collected events · {}", result.events.len()));
        theme::muted(
            ui,
            format!(
                "{} to {} (UTC)",
                timestamp(result.window.start()),
                timestamp(result.window.end())
            ),
        );
        let partial = result
            .coverage
            .iter()
            .any(|source| source.availability != Availability::Complete);
        if partial {
            theme::status(ui, "Partial event coverage", theme::Tone::Warning);
        }
        egui::CollapsingHeader::new("Event sources")
            .id_salt("timeline-event-sources")
            .show(ui, |ui| {
                for source in &result.coverage {
                    ui.small(format!(
                        "{} · {} events · {}",
                        source.category.label(),
                        source.count,
                        source.availability.label()
                    ));
                }
            });
        let export = ui.button("Preview timeline ZIP").clicked();
        if let Some(anchor) = result.anchor {
            show_restart(ui, result, anchor);
        }
        show_what_changed(ui, result);
        if result.events.is_empty() {
            let available = result
                .coverage
                .iter()
                .any(|source| source.availability != Availability::Unavailable);
            ui.label(if available {
                "No matching events in the available sources for this window."
            } else {
                "Windows event sources were unavailable."
            });
        } else {
            let grouped: HashSet<_> = result
                .what_changed
                .crash_groups
                .iter()
                .flat_map(|group| &group.crashes)
                .map(event_key)
                .collect();
            theme::section(
                ui,
                if grouped.is_empty() {
                    "Windows events"
                } else {
                    "Other Windows events"
                },
            );
            if result.events.len() == grouped.len() {
                theme::muted(
                    ui,
                    "All collected events are included in the incidents above.",
                );
            }
            theme::muted(ui, "Times show when Windows logged the events.");
            for row in result.events.iter().filter(|row| match row.channel {
                Channel::Application => !grouped.contains(&event_key(&row.key)),
                Channel::System => result.anchor != Some(row.key),
                Channel::PnpConfiguration => true,
            }) {
                ui.separator();
                ui.strong(event_title(&row.detail));
                ui.horizontal_wrapped(|ui| {
                    match row.level {
                        Some(1) => {
                            theme::status(ui, "Critical", theme::Tone::Issue);
                        }
                        Some(2) => {
                            theme::status(ui, "Error", theme::Tone::Issue);
                        }
                        Some(3) => {
                            theme::status(ui, "Warning", theme::Tone::Warning);
                        }
                        _ => {}
                    }
                    theme::muted(ui, event_time(row.key.time));
                });
                show_evidence(ui, row, None);
            }
        }
        export
    }
}

fn show_restart(ui: &mut egui::Ui, timeline: &Timeline, anchor: EventKey) {
    ui.push_id("restart incident", |ui| {
        theme::card(ui, |ui| {
            theme::section(ui, "Selected restart");
            theme::muted(ui, event_time(anchor.time));
            if let Some(row) = timeline
                .events
                .iter()
                .find(|row| row.channel == Channel::System && row.key == anchor)
            {
                ui.strong(event_title(&row.detail));
                show_evidence(ui, row, None);
            } else {
                theme::muted(
                    ui,
                    "The selected restart record was unavailable in this collection.",
                );
            }
            let updates = timeline.events.iter().filter(|row| {
                matches!(
                    row.detail,
                    Detail::Update { .. } | Detail::DriverUpdate { .. }
                )
            });
            if let Some(closest) = updates
                .clone()
                .min_by_key(|row| (row.key.time - anchor.time).abs())
            {
                let show_update = |ui: &mut egui::Ui, row: &Row| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(event_title(&row.detail));
                        theme::status(
                            ui,
                            restart_timing(row.key.time - anchor.time),
                            theme::Tone::Accent,
                        );
                    });
                    show_evidence(ui, row, None);
                };
                show_update(ui, closest);
                let remaining = updates.clone().count() - 1;
                if remaining > 0 {
                    ui.collapsing(format!("More nearby updates ({remaining})"), |ui| {
                        for row in updates.filter(|row| !std::ptr::eq(*row, closest)) {
                            show_update(ui, row);
                        }
                    });
                }
            } else {
                theme::muted(ui, "No update records in this restart window.");
            }
        })
    });
}

pub(crate) fn restart_timing(interval: Duration) -> String {
    let seconds = interval.whole_seconds().unsigned_abs();
    if seconds == 0 {
        return "At about the same time as the restart".into();
    }
    let duration = match seconds {
        1..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        _ => format!("{} h {} min", seconds / 3600, seconds % 3600 / 60),
    };
    let direction = if interval.is_negative() {
        "before"
    } else {
        "after"
    };
    format!("{duration} {direction} the restart")
}

fn show_what_changed(ui: &mut egui::Ui, timeline: &Timeline) {
    theme::card(ui, |ui| {
        theme::section(ui, "What Changed?");
        let groups = &timeline.what_changed.crash_groups;
        if groups.is_empty() {
            ui.label(
                "No repeated app crashes with identifiable program names in the collected records.",
            );
            return;
        }
        theme::muted(
            ui,
            format!(
                "Updates within {NEARBY_UPDATE_HOURS} hours of a crash. Timing can guide investigation and needs separate evidence to establish a cause."
            ),
        );
        for group in groups {
            ui.separator();
            ui.push_id(("repeat-app-crashes", group.application.as_str()), |ui| {
                ui.strong(format!(
                    "{} crashed {} times",
                    group.application.as_str(),
                    group.crashes.len()
                ));
                if let Some(latest) = group.crashes.last() {
                    theme::muted(ui, format!("Latest crash {}", event_time(latest.time)));
                }
                let mut updates = timeline.related_updates(group);
                if let Some((update, row)) = updates.next() {
                    show_nearby_update(ui, update, row);
                    let remaining = group.nearby_updates.len().saturating_sub(1);
                    if remaining > 0 {
                        ui.collapsing(format!("More nearby updates ({remaining})"), |ui| {
                            for (update, row) in updates {
                                show_nearby_update(ui, update, row);
                            }
                        });
                    }
                } else {
                    theme::muted(ui, "No nearby update records in the collected window.");
                }
                ui.collapsing("Crash evidence", |ui| {
                    for key in &group.crashes {
                        let lookup = (key.time, Channel::Application, key.record);
                        if let Ok(index) = timeline.events.binary_search_by_key(&lookup, |row| {
                            (row.key.time, row.channel, row.key.record)
                        }) {
                            let row = &timeline.events[index];
                            ui.label(row.detail.summary());
                            theme::muted(
                                ui,
                                format!("{} · {}", timestamp(key.time), row.citation()),
                            );
                        }
                    }
                });
            });
        }
    });
}

fn event_key(key: &EventKey) -> (OffsetDateTime, u64) {
    (key.time, key.record)
}

fn event_title(detail: &Detail) -> String {
    match detail {
        Detail::ApplicationCrash { application, .. } => format!(
            "{} crashed",
            application
                .as_ref()
                .map_or("Application", |app| app.as_str())
        ),
        Detail::UnexpectedRestart { code } => bugchecks::explanation(*code).1.to_owned(),
        Detail::BugcheckReport { code: Some(code) } => {
            bugchecks::explanation(Some(*code)).1.to_owned()
        }
        Detail::BugcheckReport { code: None } => "Windows reported a bugcheck".into(),
        Detail::Update { installed, kb, .. } => {
            let update = kb.map_or_else(|| "an update".into(), |kb| format!("KB{kb}"));
            if *installed {
                format!("Windows installed {update}")
            } else {
                format!("Windows couldn’t install {update}")
            }
        }
        Detail::DriverUpdate { .. } => "Windows recorded a driver update".into(),
        _ => detail.summary(),
    }
}

fn show_nearby_update(
    ui: &mut egui::Ui,
    update: &optimizer_core::timeline::NearbyUpdate,
    row: &Row,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(event_title(&row.detail));
        theme::status(ui, update.timing(), theme::Tone::Accent);
    });
    show_evidence(ui, row, Some(update.nearest_crash));
}

fn show_evidence(ui: &mut egui::Ui, row: &Row, compared_crash: Option<EventKey>) {
    egui::CollapsingHeader::new("Event evidence")
        .id_salt((row.channel.label(), event_key(&row.key)))
        .show(ui, |ui| {
            ui.label(row.detail.summary());
            theme::muted(
                ui,
                format!("{} · {}", timestamp(row.key.time), row.citation()),
            );
            if let Some(key) = compared_crash {
                theme::muted(
                    ui,
                    format!(
                        "Compared with crash at {} · Application record {}",
                        timestamp(key.time),
                        key.record
                    ),
                );
            }
        });
}

fn timestamp(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_default()
}

fn event_time(time: OffsetDateTime) -> String {
    let utc = time.to_offset(time::UtcOffset::UTC);
    format!("{} {:02}:{:02} UTC", utc.date(), utc.hour(), utc.minute())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_timing_keeps_before_after_and_simultaneous_distinct() {
        assert_eq!(
            restart_timing(Duration::minutes(-18)),
            "18 min before the restart"
        );
        assert_eq!(
            restart_timing(Duration::seconds(20)),
            "20 s after the restart"
        );
        assert_eq!(
            restart_timing(Duration::ZERO),
            "At about the same time as the restart"
        );
        assert_eq!(
            event_title(&Detail::UnexpectedRestart { code: None }),
            "Windows recorded an unclean shutdown without a stop code."
        );
    }
}
