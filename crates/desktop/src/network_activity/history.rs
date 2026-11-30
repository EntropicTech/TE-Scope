use super::{CONNECTION_REFRESH, Connections, stamp};
use crate::{
    cleanup::page_controls,
    theme::{self, Tone},
};
use eframe::egui;
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    time::{Duration, Instant},
};
use time::OffsetDateTime;

const RECENT_WINDOW: Duration = Duration::from_secs(5 * 60);
const RECENT_LIMIT: usize = 80;
const PAGE_SIZE: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GapReason {
    Hidden,
    Unavailable,
    Delayed,
}

impl GapReason {
    fn description(self) -> &'static str {
        match self {
            Self::Hidden => "Observation paused while this page was hidden",
            Self::Unavailable => "Windows endpoint data was incomplete or unavailable",
            Self::Delayed => "There was a delay between endpoint snapshots",
        }
    }
}

#[derive(Clone)]
struct Observation {
    at: OffsetDateTime,
    received: Instant,
    apps: BTreeMap<PathBuf, String>,
}

impl Observation {
    fn changes<'a>(&'a self, latest: &'a Self) -> impl Iterator<Item = (Change, &'a str)> {
        latest
            .apps
            .iter()
            .filter(|(path, _)| !self.apps.contains_key(*path))
            .map(|(_, name)| (Change::Observed, name.as_str()))
            .chain(
                self.apps
                    .iter()
                    .filter(|(path, _)| !latest.apps.contains_key(*path))
                    .map(|(_, name)| (Change::Absent, name.as_str())),
            )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Observed,
    Absent,
}

enum RecentKind {
    App(Change, String),
    Gap(GapReason),
}

struct Recent {
    at: OffsetDateTime,
    received: Instant,
    kind: RecentKind,
}

struct Comparison {
    baseline: Observation,
    crossed_gap: bool,
    differences: Vec<(Change, String)>,
    page: usize,
}

#[derive(Default)]
pub(super) struct History {
    latest: Option<Observation>,
    pending_gap: Option<GapReason>,
    recent: VecDeque<Recent>,
    recent_page: usize,
    comparison: Option<Comparison>,
}

impl History {
    pub(super) fn observe(&mut self, connections: &Connections, now: Instant) {
        self.prune(now);
        if connections.partial() {
            self.interrupt(GapReason::Unavailable);
            return;
        }
        let observation = Observation {
            at: connections.at,
            received: now,
            apps: connections
                .apps
                .iter()
                .filter_map(|app| {
                    let path = app.label.key.executable()?;
                    Some((path.to_owned(), app.label.display_name().to_string()))
                })
                .collect(),
        };
        self.record(observation);
    }

    pub(super) fn interrupt(&mut self, reason: GapReason) {
        if self.latest.take().is_some() {
            self.pending_gap = Some(reason);
        }
        if let Some(comparison) = &mut self.comparison {
            comparison.crossed_gap = true;
        }
    }

    fn record(&mut self, observation: Observation) {
        if self.latest.as_ref().is_some_and(|latest| {
            observation.received.duration_since(latest.received) >= CONNECTION_REFRESH * 3
        }) {
            self.interrupt(GapReason::Delayed);
        }
        if let Some(reason) = self.pending_gap.take() {
            self.push_recent(Recent {
                at: observation.at,
                received: observation.received,
                kind: RecentKind::Gap(reason),
            });
        }
        if let Some(latest) = self.latest.take() {
            for (change, name) in latest.changes(&observation) {
                self.push_recent(Recent {
                    at: observation.at,
                    received: observation.received,
                    kind: RecentKind::App(change, name.to_owned()),
                });
            }
        }
        if let Some(comparison) = &mut self.comparison {
            comparison.differences.clear();
            comparison.differences.extend(
                comparison
                    .baseline
                    .changes(&observation)
                    .map(|(change, name)| (change, name.to_owned())),
            );
        }
        self.latest = Some(observation);
    }

    fn push_recent(&mut self, entry: Recent) {
        if self.recent.len() == RECENT_LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(entry);
    }

    fn prune(&mut self, now: Instant) {
        while self
            .recent
            .front()
            .is_some_and(|entry| now.duration_since(entry.received) >= RECENT_WINDOW)
        {
            self.recent.pop_front();
        }
    }

    fn start_comparison(&mut self) {
        if let Some(latest) = &self.latest {
            self.comparison = Some(Comparison {
                baseline: latest.clone(),
                crossed_gap: false,
                differences: Vec::new(),
                page: 0,
            });
        }
    }

    pub(super) fn show(&mut self, ui: &mut egui::Ui) {
        self.prune(Instant::now());
        theme::card(ui, |ui| {
            theme::section(ui, "Snapshot comparison");
            theme::muted(
                ui,
                "Set a baseline, then start an app or connect a VPN to see which apps appear or stop appearing in subsequent snapshots.",
            );
            ui.horizontal_wrapped(|ui| {
                let label = if self.comparison.is_some() {
                    "Reset baseline"
                } else {
                    "Compare from now"
                };
                if ui
                    .add_enabled(self.latest.is_some(), egui::Button::new(label))
                    .clicked()
                {
                    self.start_comparison();
                }
                if self.comparison.is_some() && ui.button("Clear comparison").clicked() {
                    self.comparison = None;
                }
            });
            if let Some(comparison) = &mut self.comparison {
                show_comparison(ui, comparison, self.latest.as_ref());
            } else if self.latest.is_none() {
                theme::muted(
                    ui,
                    "Waiting for a complete endpoint snapshot to set a baseline.",
                );
            }
        });

        theme::card(ui, |ui| {
            theme::section(ui, "Recently observed");
            theme::muted(
                ui,
                "Changes in apps Windows identified in endpoint snapshots. This view keeps up to 80 entries from the last five minutes.",
            );
            if let Some(reason) = self.pending_gap {
                theme::status(ui, reason.description(), Tone::Warning);
                theme::muted(ui, "Waiting for the next complete snapshot.");
            }
            if self.recent.is_empty() {
                theme::muted(ui, "No recent changes observed.");
                return;
            }
            page_controls(ui, &mut self.recent_page, self.recent.len(), PAGE_SIZE);
            for entry in self
                .recent
                .iter()
                .rev()
                .skip(self.recent_page * PAGE_SIZE)
                .take(PAGE_SIZE)
            {
                ui.separator();
                match &entry.kind {
                    RecentKind::App(change, name) => show_change(ui, *change, name),
                    RecentKind::Gap(reason) => {
                        theme::status(ui, "Observation resumed", Tone::Warning);
                        theme::muted(ui, reason.description());
                    }
                }
                theme::muted(ui, stamp(entry.at));
            }
        });
    }
}

fn show_comparison(ui: &mut egui::Ui, comparison: &mut Comparison, latest: Option<&Observation>) {
    theme::muted(
        ui,
        format!("Baseline observed {}", stamp(comparison.baseline.at)),
    );
    if comparison.crossed_gap {
        theme::status(ui, "Observation gap since baseline", Tone::Warning);
        theme::muted(
            ui,
            "The comparison covers the two snapshots. Activity between them may have been missed.",
        );
    }
    let Some(latest) = latest else {
        theme::muted(ui, "Waiting for a complete snapshot to compare.");
        return;
    };
    theme::muted(ui, format!("Latest observed {}", stamp(latest.at)));
    if comparison.differences.is_empty() {
        theme::muted(
            ui,
            "The same identified apps were observed in both snapshots.",
        );
        return;
    }
    page_controls(
        ui,
        &mut comparison.page,
        comparison.differences.len(),
        PAGE_SIZE,
    );
    for (change, name) in comparison
        .differences
        .iter()
        .skip(comparison.page * PAGE_SIZE)
        .take(PAGE_SIZE)
    {
        ui.separator();
        show_change(ui, *change, name);
    }
}

fn show_change(ui: &mut egui::Ui, change: Change, name: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(name);
        match change {
            Change::Observed => theme::status(ui, "Newly observed", Tone::Accent),
            Change::Absent => theme::status(ui, "No longer observed", Tone::Neutral),
        };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(received: Instant, names: &[&str]) -> Observation {
        Observation {
            at: OffsetDateTime::UNIX_EPOCH,
            received,
            apps: names
                .iter()
                .map(|name| (PathBuf::from(name), (*name).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn changes_have_conservative_presence_and_compare_against_a_fixed_baseline() {
        let now = Instant::now();
        let mut history = History::default();
        history.record(snapshot(now, &["browser", "editor"]));
        assert!(history.recent.is_empty());
        history.start_comparison();
        history.record(snapshot(now + CONNECTION_REFRESH, &["editor", "game"]));
        history.record(snapshot(now + CONNECTION_REFRESH * 2, &["editor", "game"]));
        assert_eq!(history.recent.len(), 2);
        assert_eq!(
            history.comparison.as_ref().unwrap().differences,
            [
                (Change::Observed, "game".into()),
                (Change::Absent, "browser".into()),
            ]
        );
        history.record(snapshot(
            now + CONNECTION_REFRESH * 3,
            &["browser", "editor"],
        ));
        assert_eq!(history.recent.len(), 4);
        assert!(history.comparison.as_ref().unwrap().differences.is_empty());
    }

    #[test]
    fn interruptions_never_create_recent_app_changes_across_a_gap() {
        for reason in [
            GapReason::Hidden,
            GapReason::Unavailable,
            GapReason::Delayed,
        ] {
            let now = Instant::now();
            let mut history = History::default();
            history.record(snapshot(now, &["before"]));
            history.start_comparison();
            if reason != GapReason::Delayed {
                history.interrupt(reason);
                assert!(history.latest.is_none());
            }
            history.record(snapshot(now + CONNECTION_REFRESH * 3, &["after"]));
            assert_eq!(history.recent.len(), 1);
            assert!(matches!(history.recent[0].kind, RecentKind::Gap(gap) if gap == reason));
            let comparison = history.comparison.unwrap();
            assert!(comparison.crossed_gap);
            assert_eq!(comparison.differences.len(), 2);
        }
    }

    #[test]
    fn partial_endpoint_read_prevents_a_new_baseline_and_resumes_with_a_gap() {
        use super::super::{EndpointReadError, EndpointSource};

        let now = Instant::now();
        let mut history = History::default();
        history.record(snapshot(now, &["browser"]));
        let mut connections = Connections {
            at: OffsetDateTime::UNIX_EPOCH,
            sources: [
                (EndpointSource::TcpV4, Ok(0)),
                (EndpointSource::TcpV6, Err(EndpointReadError::TableChanged)),
                (EndpointSource::UdpV4, Ok(0)),
                (EndpointSource::UdpV6, Ok(0)),
            ],
            apps: Vec::new(),
        };
        history.observe(&connections, now + CONNECTION_REFRESH);
        history.start_comparison();
        assert!(history.comparison.is_none());
        assert!(history.recent.is_empty());
        connections.sources[1].1 = Ok(0);
        history.observe(&connections, now + CONNECTION_REFRESH * 2);
        assert_eq!(history.recent.len(), 1);
        assert!(matches!(
            history.recent[0].kind,
            RecentKind::Gap(GapReason::Unavailable)
        ));
    }

    #[test]
    fn recent_history_expires_by_age_and_count() {
        let now = Instant::now();
        let mut history = History::default();
        history.record(snapshot(now, &[]));
        let names: Vec<_> = (0..=RECENT_LIMIT)
            .map(|index| format!("app{index}"))
            .collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        let received = now + CONNECTION_REFRESH;
        history.record(snapshot(received, &names));
        assert_eq!(history.recent.len(), RECENT_LIMIT);
        history.prune(received + RECENT_WINDOW);
        assert!(history.recent.is_empty());
    }
}
