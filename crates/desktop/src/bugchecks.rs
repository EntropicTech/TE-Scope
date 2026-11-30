use crate::{format_bytes, jobs, theme};
use eframe::egui;
use optimizer_core::{
    DriverInventory, IncidentExport,
    bugchecks::{self, Analysis, Crash, EventKey, History, SeenCrashes},
    timeline::{Availability, Detail, Timeline},
};
use optimizer_windows::{
    bugchecks::{CrashHistory, ReportedDump, collect, incident_context},
    desktop_tools::{self, DumpList},
    user_state_directory,
};
use std::{io, path::PathBuf, sync::mpsc::Receiver, time::UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;

type ReadJob = (CrashHistory, io::Result<(PathBuf, SeenCrashes)>);

fn mark_viewed(
    seen: &mut Option<(PathBuf, SeenCrashes)>,
    message: &mut Option<String>,
    crash: &Crash,
) {
    if let Some((path, seen)) = seen
        && !seen.contains(crash)
        && let Err(error) = seen.mark(path, crash)
    {
        *message = Some(format!("Could not save viewed crash settings. {error}"));
    }
}

#[derive(Default)]
pub struct Bugchecks {
    pub history: Option<History>,
    read: Option<Receiver<io::Result<ReadJob>>>,
    install: Option<Receiver<io::Result<()>>>,
    read_dumps: Option<Receiver<io::Result<DumpList>>>,
    analyze: Option<Receiver<io::Result<()>>>,
    matching_debugger: Option<EventKey>,
    dumps: Option<DumpList>,
    dumps_error: Option<String>,
    selected_dump: Option<PathBuf>,
    reported_dumps: Vec<(EventKey, ReportedDump)>,
    context_job: Option<Receiver<io::Result<Timeline>>>,
    context_key: Option<(EventKey, EventKey)>,
    context: Option<((EventKey, EventKey), io::Result<Timeline>)>,
    summary_job: Option<Receiver<io::Result<Analysis>>>,
    summary_key: Option<EventKey>,
    summary: Option<(EventKey, io::Result<Analysis>)>,
    notes: Vec<(EventKey, String)>,
    export_requested: Option<(EventKey, EventKey)>,
    seen: Option<(PathBuf, SeenCrashes)>,
    selected: Option<EventKey>,
    jump_to_report: bool,
    filter: String,
    error: Option<String>,
    preferences_error: Option<String>,
    debugger_message: Option<String>,
    install_confirmed: bool,
    debugger_available: bool,
    console_available: bool,
}

impl Bugchecks {
    pub fn refresh(&mut self, ctx: &egui::Context) {
        if self.read.is_some() {
            return;
        }
        self.error = None;
        match jobs::start(ctx, "read-bugchecks", || {
            let history = collect()?;
            let seen = user_state_directory().and_then(|root| {
                let path = root.join("seen-bugchecks.json");
                Ok((path.clone(), SeenCrashes::read(&path)?))
            });
            Ok((history, seen))
        }) {
            Ok(job) => self.read = Some(job),
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    pub fn poll(&mut self) {
        match jobs::poll(&mut self.read) {
            Some(Ok((result, seen))) => {
                self.notes.retain(|(key, _)| {
                    result.history.crashes.iter().any(|crash| crash.key == *key)
                });
                self.reported_dumps = result.dumps;
                self.history = Some(result.history);
                match seen {
                    Ok(state) => {
                        self.seen = Some(state);
                        self.preferences_error = None;
                    }
                    Err(error) => {
                        self.preferences_error =
                            Some(format!("Could not read viewed crash settings. {error}"))
                    }
                }
            }
            Some(Err(error)) => self.error = Some(error.to_string()),
            None => {}
        }
        if let Some(result) = jobs::poll(&mut self.context_job)
            && let Some(key) = self.context_key.take()
        {
            self.context = Some((key, result));
        }
        if let Some(result) = jobs::poll(&mut self.summary_job)
            && let Some(key) = self.summary_key.take()
        {
            self.summary = Some((key, result));
        }
        if let Some(result) = jobs::poll(&mut self.install) {
            self.debugger_available = desktop_tools::windbg_available();
            self.debugger_message = Some(match result {
                Ok(()) if self.debugger_available => "WinDbg is ready.".into(),
                Ok(()) => {
                    "Finish setup in the installer if it opened, then select Check for WinDbg."
                        .into()
                }
                Err(error) => format!("WinDbg installation did not complete. {error}"),
            });
        }
        if let Some(result) = jobs::poll(&mut self.read_dumps) {
            match result {
                Ok(dumps) => {
                    if let Some(old) = &self.dumps
                        && let Some(selected) = &self.selected_dump
                        && old.files.iter().any(|dump| &dump.path == selected)
                        && !dumps.files.iter().any(|dump| &dump.path == selected)
                    {
                        self.selected_dump = None;
                    }
                    self.dumps = Some(dumps);
                }
                Err(error) => self.dumps_error = Some(error.to_string()),
            }
        }
        if let Some(result) = jobs::poll(&mut self.analyze) {
            self.debugger_message = Some(match result {
                Ok(()) => "Opened the selected dump in WinDbg. Microsoft symbols may download during analysis.".into(),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    "Windows denied access to this dump. Use Browse for a dump to select a readable local copy.".into()
                }
                Err(error) => format!("Could not open the dump in WinDbg. {error}"),
            });
        }
    }

    pub fn unread_crashes(&self) -> impl Iterator<Item = &Crash> {
        self.history
            .iter()
            .flat_map(|history| &history.crashes)
            .filter(|crash| {
                crash.code.is_some()
                    && !self
                        .seen
                        .as_ref()
                        .is_some_and(|(_, seen)| seen.contains(crash))
            })
    }

    pub fn open_crash(&mut self, ctx: &egui::Context, key: EventKey) {
        self.open_page(ctx);
        self.filter.clear();
        self.selected = Some(key);
        self.jump_to_report = true;
        if let Some(crash) = self
            .history
            .iter()
            .flat_map(|history| &history.crashes)
            .find(|crash| crash.key == key)
        {
            mark_viewed(&mut self.seen, &mut self.preferences_error, crash);
        }
    }

    pub fn open_page(&mut self, ctx: &egui::Context) {
        self.check_debugger();
        if self.dumps.is_none() {
            self.refresh_dumps(ctx);
        }
    }

    fn check_debugger(&mut self) {
        self.debugger_available = desktop_tools::windbg_available();
        self.console_available = desktop_tools::console_debugger_available();
    }

    fn refresh_dumps(&mut self, ctx: &egui::Context) {
        if self.read_dumps.is_none() {
            self.dumps_error = None;
            match jobs::start(ctx, "find-crash-dumps", desktop_tools::standard_dumps) {
                Ok(job) => self.read_dumps = Some(job),
                Err(error) => self.dumps_error = Some(error.to_string()),
            }
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) -> Option<EventKey> {
        ui.horizontal_wrapped(|ui| {
            theme::title(ui, "Bugcheck Analyzer");
            if ui
                .add_enabled(self.read.is_none(), egui::Button::new("Refresh history"))
                .clicked()
            {
                self.refresh(ui.ctx());
            }
        });
        if self.read.is_some() {
            theme::status(ui, "Reading Windows crash history…", theme::Tone::Accent);
        }
        if let Some(error) = &self.error {
            theme::status(ui, "Crash history unavailable", theme::Tone::Issue);
            theme::muted(ui, error);
        }
        if let Some(message) = &self.preferences_error {
            ui.label(message);
        }
        let mut anchor = None;
        let selected = self.selected_crash().cloned();
        if let Some(crash) = &selected {
            self.selected = Some(crash.key);
            anchor = self.show_report(ui, crash);
        }
        if let Some(history) = &self.history {
            if history.partial {
                theme::status(ui, "Partial crash history", theme::Tone::Warning);
            }
            if history.crashes.is_empty() {
                ui.label("No Windows crashes or unexpected restarts found in the last 30 days.");
            } else {
                theme::section(ui, "Incident history");
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Search crashes by date, code, or name"),
                );
                let filter = self.filter.trim().to_lowercase();
                let mut matched = false;
                for crash in &history.crashes {
                    let (name, meaning, _) = bugchecks::explanation(crash.code);
                    let code = crash
                        .code
                        .map_or_else(String::new, |code| format!("0x{code:08X}"));
                    let date = stamp(crash.anchor().time);
                    let short = crash
                        .code
                        .map_or_else(String::new, |code| format!("0x{code:X}"));
                    if !meaning.to_lowercase().contains(&filter)
                        && !date.to_lowercase().contains(&filter)
                        && !code.to_lowercase().contains(&filter)
                        && !short.to_lowercase().contains(&filter)
                        && !name.to_lowercase().contains(&filter)
                        && !crash
                            .key
                            .time
                            .format(&Rfc3339)
                            .unwrap_or_default()
                            .to_lowercase()
                            .contains(&filter)
                    {
                        continue;
                    }
                    matched = true;
                    let seen = self
                        .seen
                        .as_ref()
                        .is_some_and(|(_, seen)| seen.contains(crash));
                    let clicked = ui
                        .horizontal_wrapped(|ui| {
                            let clicked = ui
                                .selectable_label(
                                    self.selected == Some(crash.key),
                                    format!("{} · {date}", crash.kind_label()),
                                )
                                .clicked();
                            if !seen && crash.code.is_some() {
                                theme::status(ui, "New bugcheck", theme::Tone::Warning);
                            }
                            clicked
                        })
                        .inner;
                    if clicked {
                        self.selected = Some(crash.key);
                        mark_viewed(&mut self.seen, &mut self.preferences_error, crash);
                        self.jump_to_report = true;
                        ui.ctx().request_repaint();
                    }
                }
                if !matched {
                    ui.label("No crashes match the search.");
                }
            }
        }
        if selected.is_none() {
            self.show_debugger(ui);
        } else {
            ui.collapsing("Other local dumps and debugger setup", |ui| {
                self.show_debugger(ui)
            });
        }
        anchor
    }

    fn selected_crash(&self) -> Option<&Crash> {
        let crashes = &self.history.as_ref()?.crashes;
        self.selected
            .and_then(|key| crashes.iter().find(|crash| crash.key == key))
            .or_else(|| crashes.first())
    }

    fn context_for(&self, crash: &Crash) -> Option<&io::Result<Timeline>> {
        self.context
            .as_ref()
            .filter(|(observed, _)| *observed == (crash.key, crash.anchor()))
            .map(|(_, result)| result)
    }

    fn start_context(&mut self, ctx: &egui::Context, key: EventKey, anchor: EventKey) {
        if self.context_job.is_some() {
            return;
        }
        match jobs::start(ctx, "read-restart-evidence", move || {
            incident_context(anchor)
        }) {
            Ok(job) => {
                self.context = None;
                self.context_job = Some(job);
                self.context_key = Some((key, anchor));
            }
            Err(error) => self.context = Some(((key, anchor), Err(error))),
        }
    }

    pub fn take_export(
        &mut self,
        drivers: Option<&DriverInventory>,
    ) -> Option<Result<IncidentExport, Box<dyn std::error::Error>>> {
        let (key, anchor) = self.export_requested.take()?;
        let crash = self
            .history
            .as_ref()?
            .crashes
            .iter()
            .find(|crash| crash.key == key && crash.anchor() == anchor)?;
        let context = self
            .context_for(crash)
            .and_then(|result| result.as_ref().ok());
        let analysis = self
            .summary
            .as_ref()
            .filter(|(key, _)| *key == crash.key)
            .and_then(|(_, result)| result.as_ref().ok());
        let note = self
            .notes
            .iter()
            .find(|(key, _)| *key == crash.key)
            .map_or("", |(_, note)| note.as_str());
        Some(IncidentExport::from_crash(
            crash, context, drivers, analysis, note,
        ))
    }

    fn show_report(&mut self, ui: &mut egui::Ui, crash: &Crash) -> Option<EventKey> {
        let heading = ui.cursor().top();
        let anchor = crash.anchor();
        let (name, meaning, next) = bugchecks::explanation(crash.code);
        let mut open_timeline = false;
        let mut refresh = false;
        ui.push_id((crash.key.record, crash.key.time), |ui| {
            theme::card(ui, |ui| {
            theme::section(ui, crash.kind_label());
            ui.label(meaning);
            ui.horizontal_wrapped(|ui| {
                theme::muted(ui, format!("Windows recorded the restart {}", stamp(anchor.time)));
                if let Some(code) = crash.code {
                    ui.monospace(format!("0x{code:08X}"));
                }
            });
            ui.label(crash.dump.label());
            if let Some(history) = &self.history { show_recurrence(ui, crash, history); }
            ui.separator();
            ui.strong("What to check next");
            let context = self.context_for(crash);
            let timeline = context.and_then(|result| result.as_ref().ok());
            let dump_error = timeline.is_some_and(|timeline| {
                timeline.events.iter().any(|row| {
                    row.provider == "volmgr" && row.key.time >= anchor.time - time::Duration::minutes(15)
                })
            });
            if dump_error && crash.dump != bugchecks::DumpStatus::Available {
                ui.label("Windows logged a nearby dump failure. Review the crash dump and paging file configuration in Windows.");
            } else {
                ui.label(next);
            }
            self.show_matching_dump(ui, crash);
            ui.separator();
            ui.strong("Nearby Windows evidence");
            if let Some(result) = self.context_for(crash) {
                match result {
                    Ok(timeline) => show_context(ui, timeline, anchor),
                    Err(error) => {
                        theme::status(ui, "Nearby evidence unavailable", theme::Tone::Warning);
                        theme::muted(ui, error.to_string());
                    }
                }
            } else if self.context_key == Some((crash.key, anchor)) {
                theme::muted(ui, "Reading Windows events…");
            } else if crash.nearby.is_empty() {
                theme::muted(ui, "Collect nearby evidence to check for hardware, storage, power, and update events.");
            } else {
                for event in &crash.nearby {
                    let description = if event.provider == "Microsoft-Windows-WHEA-Logger" {
                        "Windows hardware event"
                    } else {
                        "Windows storage event"
                    };
                    let relative = crate::timeline::restart_timing(event.key.time - anchor.time);
                    ui.label(format!("{description} · {relative}"));
                }
            }
            ui.horizontal_wrapped(|ui| {
                let label = if self.context_for(crash).is_some() {
                    "Refresh evidence"
                } else {
                    "Collect nearby evidence"
                };
                refresh = ui.add_enabled(self.context_job.is_none(), egui::Button::new(label)).clicked();
                open_timeline = ui.button("Open restart timeline").clicked();
            });
            ui.collapsing("Windows crash record", |ui| {
                if crash.code.is_some() { ui.label(name); }
                theme::muted(ui, format!("{} · System record {}", crash.source.label(), crash.key.record));
                if let Some(related) = crash.related { theme::muted(ui, format!("Related System record {}", related.record)); }
            });
            ui.separator();
            let collecting = self.context_key == Some((crash.key, anchor)) || self.summary_key == Some(crash.key);
            if ui.add_enabled(!collecting, theme::primary(ui, "Preview incident export")).clicked() {
                self.export_requested = Some((crash.key, anchor));
            }
            ui.collapsing("Add a note about what you were doing", |ui| {
                let index = self.notes.iter().position(|(key, _)| *key == crash.key).unwrap_or(self.notes.len());
                if index == self.notes.len() { self.notes.push((crash.key, String::new())); }
                ui.add(egui::TextEdit::multiline(&mut self.notes[index].1)
                    .char_limit(bugchecks::NOTE_LIMIT)
                    .desired_rows(2)
                    .hint_text("For example, the PC was waking from sleep."));
                theme::muted(ui, "The preview includes the note you enter here.");
            });
            });
        });
        if std::mem::take(&mut self.jump_to_report) {
            ui.scroll_to_rect(
                egui::Rect::from_min_size(
                    egui::pos2(ui.min_rect().left(), heading),
                    egui::Vec2::ZERO,
                ),
                Some(egui::Align::TOP),
            );
        }
        if refresh {
            self.start_context(ui.ctx(), crash.key, anchor);
        }
        open_timeline.then_some(anchor)
    }

    fn show_matching_dump(&mut self, ui: &mut egui::Ui, crash: &Crash) {
        let Some((_, dump)) = self
            .reported_dumps
            .iter()
            .find(|(key, _)| *key == crash.key)
        else {
            return;
        };
        if !self.console_available && !self.debugger_available {
            theme::muted(
                ui,
                "Install or check your debugger under Other local dumps and debugger setup to analyze this file.",
            );
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if self.console_available
                && ui
                    .add_enabled(
                        self.summary_job.is_none(),
                        theme::primary(ui, "Analyze matching dump locally"),
                    )
                    .clicked()
            {
                let dump = dump.clone();
                let expected = crash.code;
                self.summary = None;
                match jobs::start(ui.ctx(), "summarize-crash-dump", move || {
                    desktop_tools::summarize_reported_dump(&dump, expected)
                }) {
                    Ok(job) => {
                        self.summary_key = Some(crash.key);
                        self.summary_job = Some(job);
                    }
                    Err(error) => self.summary = Some((crash.key, Err(error))),
                }
            }
            if self.debugger_available
                && ui
                    .add_enabled(
                        self.analyze.is_none(),
                        egui::Button::new("Analyze matching dump in WinDbg"),
                    )
                    .clicked()
            {
                let dump = dump.clone();
                self.matching_debugger = Some(crash.key);
                self.debugger_message = None;
                match jobs::start(ui.ctx(), "open-matching-crash-dump", move || {
                    desktop_tools::analyze_dump(dump.checked_path()?)
                }) {
                    Ok(job) => self.analyze = Some(job),
                    Err(error) => self.debugger_message = Some(error.to_string()),
                }
            }
        });
        if self.summary_key == Some(crash.key) {
            theme::muted(ui, "Analyzing the matched dump locally…");
        }
        if self.matching_debugger == Some(crash.key)
            && let Some(message) = &self.debugger_message
        {
            theme::muted(ui, message);
        }
        if let Some((key, result)) = &self.summary
            && *key == crash.key
        {
            match result {
                Ok(result) => show_analysis(ui, result),
                Err(error) => {
                    theme::status(ui, "Local analysis unavailable", theme::Tone::Warning);
                    theme::muted(ui, error.to_string());
                }
            }
        }
    }

    fn show_debugger(&mut self, ui: &mut egui::Ui) {
        ui.separator();
        theme::section(ui, "Crash dump analysis");
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.read_dumps.is_none(),
                    egui::Button::new("Refresh dumps"),
                )
                .clicked()
            {
                self.refresh_dumps(ui.ctx());
            }
            if ui.button("Browse for a dump…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("Windows crash dump", &["dmp"])
                    .pick_file()
            {
                self.selected_dump = Some(path);
            }
        });
        if self.read_dumps.is_some() {
            ui.label("Looking for Windows crash dumps…");
        }
        if let Some(error) = &self.dumps_error {
            ui.label(format!(
                "Could not check the standard Windows dump locations. {error}"
            ));
        }
        if let Some(dumps) = &self.dumps {
            if dumps.files.is_empty() && !dumps.partial {
                ui.label("No crash dumps found in the standard Windows locations.");
            }
            if dumps.partial {
                ui.small("Some standard dump locations or files were unavailable, or the search limit was reached.");
            }
            for dump in &dumps.files {
                let name = dump.path.file_name().unwrap_or_default().to_string_lossy();
                let modified = dump
                    .modified
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .and_then(|age| {
                        time::OffsetDateTime::from_unix_timestamp_nanos(age.as_nanos() as i128).ok()
                    })
                    .and_then(|time| time.format(&Rfc3339).ok())
                    .unwrap_or_else(|| "Date unavailable".into());
                if ui
                    .selectable_label(
                        self.selected_dump.as_ref() == Some(&dump.path),
                        format!("{name} · {modified} · {}", format_bytes(dump.bytes)),
                    )
                    .clicked()
                {
                    self.selected_dump = Some(dump.path.clone());
                }
            }
        }
        if let Some(path) = &self.selected_dump {
            ui.small(format!(
                "Selected dump · {}",
                path.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
        ui.horizontal_wrapped(|ui| {
            if self.debugger_available
                && ui
                    .add_enabled(
                        self.selected_dump.is_some() && self.analyze.is_none(),
                        egui::Button::new("Analyze selected dump in WinDbg"),
                    )
                    .clicked()
                && let Some(path) = self.selected_dump.clone()
            {
                self.matching_debugger = None;
                self.debugger_message = None;
                match jobs::start(ui.ctx(), "open-crash-dump", move || {
                    desktop_tools::analyze_dump(&path)
                }) {
                    Ok(job) => self.analyze = Some(job),
                    Err(error) => self.debugger_message = Some(error.to_string()),
                }
            }
            if !self.debugger_available
                && ui
                    .add_enabled(self.install.is_none(), egui::Button::new("Install WinDbg"))
                    .clicked()
            {
                self.install_confirmed = true;
            }
            if ui.button("Check for WinDbg").clicked() {
                self.check_debugger();
            }
            ui.hyperlink_to(
                "Microsoft’s install page",
                "https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/",
            );
        });
        if self.install_confirmed {
            ui.label("Install Microsoft WinDbg with Windows Package Manager?");
            ui.horizontal(|ui| {
                if ui.button("Install Microsoft WinDbg").clicked() {
                    self.install_confirmed = false;
                    match jobs::start(ui.ctx(), "install-windbg", desktop_tools::install_windbg) {
                        Ok(job) => self.install = Some(job),
                        Err(error) => self.debugger_message = Some(error.to_string()),
                    }
                }
                if ui.button("Cancel").clicked() {
                    self.install_confirmed = false;
                }
            });
        }
        if self.install.is_some() {
            ui.label("Waiting for Windows Package Manager…");
        }
        if let Some(message) = &self.debugger_message {
            ui.label(message);
        }
    }
}

fn stamp(time: time::OffsetDateTime) -> String {
    let utc = time.to_offset(time::UtcOffset::UTC);
    format!("{} {:02}:{:02} UTC", utc.date(), utc.hour(), utc.minute())
}

fn show_recurrence(ui: &mut egui::Ui, selected: &Crash, history: &History) {
    let similar: Vec<_> = history
        .crashes
        .iter()
        .filter(|crash| {
            crash.code == selected.code && (crash.code.is_some() || crash.source == selected.source)
        })
        .collect();
    if similar.len() < 2 {
        return;
    }
    let label = match selected.code {
        Some(code) => format!("{} incidents with stop code 0x{code:08X}", similar.len()),
        None => format!(
            "{} incidents with the same Windows report type and no stop code",
            similar.len()
        ),
    };
    ui.collapsing(label, |ui| {
        for crash in &similar {
            theme::muted(ui, stamp(crash.anchor().time));
        }
        let mut common = Vec::new();
        for event in &selected.nearby {
            let signature = (event.provider, event.event_id);
            if !common.contains(&signature)
                && similar.iter().all(|crash| {
                    crash
                        .nearby
                        .iter()
                        .any(|event| (event.provider, event.event_id) == signature)
                })
            {
                common.push(signature);
            }
        }
        if !common.is_empty() {
            ui.label("Windows event types seen near each incident");
            for (provider, event_id) in common {
                theme::muted(ui, format!("{provider} · Event {event_id}"));
            }
        }
        theme::muted(
            ui,
            "Repeated records can help narrow down the investigation.",
        );
    });
}

fn show_context(ui: &mut egui::Ui, timeline: &Timeline, anchor: EventKey) {
    let relevant = timeline.events.iter().filter(|row| {
        matches!(
            row.detail,
            Detail::Hardware
                | Detail::Storage { .. }
                | Detail::PowerContext { .. }
                | Detail::Update { .. }
                | Detail::DriverUpdate { .. }
        )
    });
    let mut nearest: Vec<_> = relevant.collect();
    nearest.sort_by_key(|row| (row.key.time - anchor.time).abs());
    if nearest.is_empty() {
        theme::muted(
            ui,
            "No matching hardware, storage, power, or update events in the available sources.",
        );
    }
    for row in nearest.into_iter().take(5) {
        ui.horizontal_wrapped(|ui| {
            ui.label(row.detail.summary());
            theme::muted(
                ui,
                crate::timeline::restart_timing(row.key.time - anchor.time),
            );
        });
    }
    if timeline
        .coverage
        .iter()
        .any(|source| source.availability != Availability::Complete)
    {
        theme::status(
            ui,
            "Some event sources were incomplete",
            theme::Tone::Warning,
        );
    }
    ui.collapsing("Event sources and evidence", |ui| {
        for source in &timeline.coverage {
            theme::muted(
                ui,
                format!(
                    "{} · {} · {}",
                    source.category.label(),
                    source.count,
                    source.availability.label()
                ),
            );
        }
        for row in &timeline.events {
            ui.separator();
            ui.label(row.detail.summary());
            theme::muted(ui, format!("{} · {}", stamp(row.key.time), row.citation()));
        }
    });
}

fn show_analysis(ui: &mut egui::Ui, analysis: &Analysis) {
    theme::section(ui, "Local dump summary");
    if let Some(code) = analysis.code {
        ui.monospace(format!("Stop code 0x{code:08X}"));
    }
    if let Some(module) = &analysis.module {
        ui.label(format!("Debugger lead · {}", module.as_str()));
        theme::muted(ui, "Use this module as a clue when reviewing the evidence.");
    } else {
        theme::muted(
            ui,
            "No module was identified in the available debugger output.",
        );
    }
    if analysis.reported_symbol_problem {
        theme::status(
            ui,
            "Debugger reported incomplete or incorrect symbols",
            theme::Tone::Warning,
        );
    }
    if analysis.parameters.iter().any(Option::is_some) {
        ui.collapsing("Stop-code parameters", |ui| {
            for (index, value) in analysis.parameters.iter().enumerate() {
                if let Some(value) = value {
                    ui.monospace(format!("Parameter {} · 0x{value:016X}", index + 1));
                }
            }
        });
    }
}
