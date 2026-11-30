use crate::{jobs, theme};
use eframe::egui;
use optimizer_windows::startup::{
    self, Coverage, Entry, Inventory, Source, State, TaskChange, TaskTarget,
};
use std::{io, sync::mpsc::Receiver};
use time::OffsetDateTime;

#[derive(Clone, Copy, Default, PartialEq)]
enum Scope {
    #[default]
    Apps,
    Tasks,
    All,
}

impl Scope {
    const ALL: [Self; 3] = [Self::Apps, Self::Tasks, Self::All];

    fn label(self) -> &'static str {
        match self {
            Self::Apps => "Sign-in apps",
            Self::Tasks => "Scheduled tasks",
            Self::All => "All entries",
        }
    }

    fn includes(self, source: Source) -> bool {
        match self {
            Self::Apps => source != Source::Task,
            Self::Tasks => source == Source::Task,
            Self::All => true,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum StateFilter {
    #[default]
    Any,
    Enabled,
    Disabled,
    Unconfirmed,
}

impl StateFilter {
    const ALL: [Self; 4] = [Self::Any, Self::Enabled, Self::Disabled, Self::Unconfirmed];

    fn label(self) -> &'static str {
        match self {
            Self::Any => "Any status",
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Unconfirmed => "Unconfirmed",
        }
    }

    fn includes(self, state: State) -> bool {
        match self {
            Self::Any => true,
            Self::Enabled => state == State::Enabled,
            Self::Disabled => state == State::Disabled,
            Self::Unconfirmed => matches!(state, State::Configured | State::Unavailable),
        }
    }
}

#[derive(Default)]
pub struct StartupView {
    inventory: Option<Inventory>,
    pending: Option<Receiver<io::Result<Inventory>>>,
    error: Option<String>,
    query: String,
    scope: Scope,
    filter: StateFilter,
    selected: Option<usize>,
    preparing: Option<Receiver<io::Result<TaskChange>>>,
    review: Option<TaskChange>,
    applying: Option<Receiver<io::Result<TaskTarget>>>,
    undo: Option<TaskTarget>,
    management: Option<String>,
    returning_from_settings: Option<bool>,
}

enum DetailsAction {
    None,
    Close,
    OpenSettings,
    Review(TaskTarget),
}

impl StartupView {
    pub fn open_page(&mut self, ctx: &egui::Context) {
        if self.inventory.is_none() && self.pending.is_none() {
            self.refresh(ctx);
        }
    }

    pub fn poll(&mut self, ctx: &egui::Context) {
        match jobs::poll(&mut self.pending) {
            Some(Ok(inventory)) => {
                self.inventory = Some(inventory);
                self.error = None;
                self.selected = None;
            }
            Some(Err(error)) => {
                self.error = Some(format!("Could not read startup entries. {error}"))
            }
            None => {}
        }
        if let Some(result) = jobs::poll(&mut self.preparing) {
            match result {
                Ok(preview) => self.review = Some(preview),
                Err(error) => self.management = Some(error.to_string()),
            }
        }
        if let Some(result) = jobs::poll(&mut self.applying) {
            self.management = Some(match result {
                Ok(undo) => {
                    let state = if undo.enables() {
                        "disabled"
                    } else {
                        "enabled"
                    };
                    let message = format!("Windows confirmed {} is {state}.", undo.location());
                    self.undo = Some(undo);
                    message
                }
                Err(error) => format!("Could not verify the task change. {error}"),
            });
            self.refresh(ctx);
        }
        if let Some(lost_focus) = self.returning_from_settings
            && let Some(focused) = ctx.input(|input| input.viewport().focused)
        {
            if !focused {
                self.returning_from_settings = Some(true);
            } else if lost_focus && self.pending.is_none() {
                self.returning_from_settings = None;
                self.refresh(ctx);
            }
        }
    }

    fn changing(&self) -> bool {
        self.preparing.is_some() || self.review.is_some() || self.applying.is_some()
    }

    fn prepare_change(&mut self, ctx: &egui::Context, target: TaskTarget) {
        self.management = None;
        match jobs::start(ctx, "preview-startup-task-change", move || target.prepare()) {
            Ok(job) => self.preparing = Some(job),
            Err(error) => self.management = Some(error.to_string()),
        }
    }

    fn show_review(&mut self, ctx: &egui::Context) {
        let Some(change) = &self.review else { return };
        let (action, state, effect) = if change.enables() {
            (
                "Enable task",
                "Disabled → Enabled",
                "Windows can run this task again when its triggers and conditions are met.",
            )
        } else {
            (
                "Disable task",
                "Enabled → Disabled",
                "Windows will skip future runs for this task, including its other triggers.",
            )
        };
        let modal = egui::Modal::new(egui::Id::new("review startup task change")).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 64.0).clamp(280.0, 540.0));
            ui.heading(action);
            ui.strong(display_name(&change.entry));
            ui.label(state);
            theme::muted(ui, change.entry.trigger);
            ui.label(effect);
            theme::muted(ui, "This change does not start or stop a running process.");
            egui::ScrollArea::vertical()
                .max_height((ctx.screen_rect().height() - 200.0).clamp(100.0, 280.0))
                .show(ui, |ui| {
                    show_purpose(ui, &change.entry);
                    show_configuration(ui, &change.entry);
                });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                let cancel = ui.button("Cancel").clicked();
                let apply = ui.add(theme::primary(ui, action)).clicked();
                (cancel, apply)
            })
            .inner
        });
        if modal.inner.1 {
            if let Some(change) = self.review.take() {
                match jobs::start(ctx, "apply-startup-task-change", move || change.apply()) {
                    Ok(job) => self.applying = Some(job),
                    Err(error) => self.management = Some(error.to_string()),
                }
            }
        } else if modal.inner.0 || modal.should_close() {
            self.review = None;
        }
    }

    fn refresh(&mut self, ctx: &egui::Context) {
        match jobs::start(ctx, "read-startup-inventory", || Ok(startup::collect())) {
            Ok(job) => {
                self.pending = Some(job);
                self.error = None;
            }
            Err(error) => {
                self.error = Some(format!("Could not start the startup inventory. {error}"))
            }
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            theme::title(ui, "Startup & Sign-in");
            if ui
                .add_enabled(
                    self.pending.is_none() && !self.changing(),
                    egui::Button::new("Refresh entries"),
                )
                .clicked()
            {
                self.refresh(ui.ctx());
            }
        });
        if let Some(message) = &self.error {
            theme::status(ui, "Couldn’t refresh startup entries", theme::Tone::Issue);
            theme::muted(ui, message);
        }
        if self.pending.is_some() {
            theme::status(ui, "Reading Windows startup sources…", theme::Tone::Accent);
        }
        if self.preparing.is_some() {
            ui.label("Checking the current task setting…");
        }
        if self.applying.is_some() {
            ui.label("Applying and verifying the task setting…");
        }
        if let Some(message) = &self.management {
            ui.label(message);
        }
        if !self.changing()
            && let Some(undo) = &self.undo
            && ui.button("Undo task change").clicked()
        {
            self.prepare_change(ui.ctx(), undo.clone());
        }
        let Some(inventory) = &self.inventory else {
            return;
        };
        let can_open_details = !self.changing();
        show_overview(ui, inventory);
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            theme::section(ui, "Startup entries");
            ui.horizontal_wrapped(|ui| {
                let was_empty = self.query.trim().is_empty();
                let search = egui::TextEdit::singleline(&mut self.query)
                    .id_salt("startup search")
                    .desired_width(ui.available_width().min(330.0))
                    .hint_text("Search names, locations, or commands");
                if ui.add(search).changed() && was_empty && !self.query.trim().is_empty() {
                    self.scope = Scope::All;
                }
                if !self.query.is_empty() && ui.button("Clear search").clicked() {
                    self.query.clear();
                }
                egui::ComboBox::from_id_salt("startup status")
                    .selected_text(self.filter.label())
                    .show_ui(ui, |ui| {
                        for filter in StateFilter::ALL {
                            ui.selectable_value(&mut self.filter, filter, filter.label());
                        }
                    });
            });
            let query = self.query.trim().to_lowercase();
            let mut matching: Vec<_> = inventory
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| self.filter.includes(entry.state) && matches(entry, &query))
                .collect();
            let tasks = matching
                .iter()
                .filter(|(_, entry)| entry.source == Source::Task)
                .count();
            let counts = [matching.len() - tasks, tasks, matching.len()];
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (scope, count) in Scope::ALL.into_iter().zip(counts) {
                    ui.selectable_value(
                        &mut self.scope,
                        scope,
                        format!("{}  {count}", scope.label()),
                    );
                }
            });
            ui.add_space(6.0);
            matching.retain(|(_, entry)| self.scope.includes(entry.source));
            if matching.is_empty() {
                ui.separator();
                theme::muted(
                    ui,
                    if query.is_empty() && self.filter == StateFilter::Any {
                        "No entries in this view."
                    } else {
                        "No entries match these filters."
                    },
                );
            }
            matching.sort_by_key(|(_, entry)| match entry.state {
                State::Enabled => 0,
                State::Configured | State::Unavailable => 1,
                State::Disabled => 2,
            });
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for (index, entry) in matching {
                    ui.separator();
                    if ui
                        .push_id(index, |ui| {
                            ui.add_enabled_ui(can_open_details, |ui| show_row(ui, entry))
                                .inner
                        })
                        .inner
                    {
                        self.selected = Some(index);
                    }
                }
            });
        });
        if let Some(index) = self.selected
            && let Some(entry) = inventory.entries.get(index)
        {
            match show_details(ui.ctx(), entry) {
                DetailsAction::None => {}
                DetailsAction::Close => self.selected = None,
                DetailsAction::OpenSettings => match startup::open_startup_apps() {
                    Ok(()) => {
                        self.selected = None;
                        self.returning_from_settings = Some(false);
                        self.management = Some("Use the app’s switch in Windows Startup Apps. Refresh entries here to check its state.".into());
                    }
                    Err(error) => {
                        self.selected = None;
                        self.management = Some(error.to_string());
                    }
                },
                DetailsAction::Review(target) => {
                    self.selected = None;
                    self.prepare_change(ui.ctx(), target);
                }
            }
        }
        self.show_review(ui.ctx());
    }
}

fn show_overview(ui: &mut egui::Ui, inventory: &Inventory) {
    let enabled = inventory
        .entries
        .iter()
        .filter(|entry| entry.state == State::Enabled)
        .count();
    let disabled = inventory
        .entries
        .iter()
        .filter(|entry| entry.state == State::Disabled)
        .count();
    let unconfirmed = inventory.entries.len() - enabled - disabled;
    let partial = inventory
        .sources
        .iter()
        .any(|source| !matches!(source.coverage, Coverage::Complete));
    theme::card(ui, |ui| {
        theme::section(ui, "Startup summary");
        ui.horizontal_wrapped(|ui| {
            overview_stat(ui, enabled, "Enabled");
            overview_stat(ui, disabled, "Disabled");
            overview_stat(ui, unconfirmed, "Unconfirmed");
        });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            let timing = match &inventory.timing.coverage {
                Coverage::Unavailable(_) => "Windows startup timing unavailable".into(),
                _ if inventory.timing.count == 0 => {
                    "No matching startup timing in the last 7 days".into()
                }
                _ => format!(
                    "Windows recorded timing for {} entries in the last 7 days",
                    inventory.timing.count
                ),
            };
            theme::muted(ui, timing);
            theme::muted(ui, format!("Checked {}", timestamp(inventory.collected_at)));
        });
        egui::CollapsingHeader::new(if partial {
            "Windows sources · Partial coverage"
        } else {
            "Windows sources"
        })
        .id_salt("startup-source-coverage")
        .show(ui, |ui| {
            ui.small("These sources reflect what your Windows account can read.");
            for source in inventory
                .sources
                .iter()
                .chain(std::iter::once(&inventory.timing))
            {
                ui.label(&source.location);
                theme::muted(
                    ui,
                    format!("{} entries · {}", source.count, source.coverage.label()),
                );
            }
        });
    });
}

fn overview_stat(ui: &mut egui::Ui, count: usize, label: &str) {
    ui.vertical(|ui| {
        ui.label(egui::RichText::new(count.to_string()).size(21.0).strong());
        theme::muted(ui, label);
    });
    ui.add_space(20.0);
}

fn show_status(ui: &mut egui::Ui, state: State) {
    let (label, tone) = match state {
        State::Enabled => ("Enabled", theme::Tone::Accent),
        State::Disabled => ("Disabled", theme::Tone::Neutral),
        State::Configured | State::Unavailable => ("Unconfirmed", theme::Tone::Warning),
    };
    theme::status(ui, label, tone);
}

fn show_row(ui: &mut egui::Ui, entry: &Entry) -> bool {
    let metadata = format!("{} · {}", entry.source.label(), entry.trigger);
    let status_width = 116.0;
    let name_width = (ui.available_width() - status_width - ui.spacing().item_spacing.x).max(0.0);
    let mut selected = false;
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(name_width, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(name_width);
                selected = ui
                    .add(
                        egui::Button::new(egui::RichText::new(display_name(entry)).strong())
                            .truncate(),
                    )
                    .on_hover_text("View launch details")
                    .clicked();
                theme::muted(ui, metadata);
            },
        );
        ui.vertical(|ui| {
            show_status(ui, entry.state);
            if let Some(impact) = entry.impact {
                ui.label(
                    egui::RichText::new(format!("{} ms reported delay", impact.added_ms)).small(),
                );
            }
        });
    });
    selected
}

fn matches(entry: &Entry, query: &str) -> bool {
    query.is_empty()
        || [
            display_name(entry),
            entry.name.as_str(),
            &entry.location,
            entry.trigger,
            entry.source.label(),
        ]
        .into_iter()
        .chain(entry.actions.iter().map(String::as_str))
        .any(|field| field.to_lowercase().contains(query))
}

fn display_name(entry: &Entry) -> &str {
    if entry.source == Source::Registry {
        for (prefix, length, label) in [
            ("Mozilla-Firefox-", 16, "Mozilla Firefox"),
            (
                "MicrosoftEdgeAutoLaunch_",
                32,
                "Microsoft Edge background launch",
            ),
        ] {
            if entry.name.strip_prefix(prefix).is_some_and(|suffix| {
                suffix.len() == length && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
            }) {
                return label;
            }
        }
        if entry.name == "AMDNoiseSuppression" {
            return "AMD Noise Suppression";
        }
    }
    &entry.name
}

fn is_run_once(entry: &Entry) -> bool {
    entry.source == Source::Registry
        && entry
            .location
            .split(" · ")
            .next()
            .is_some_and(|key| key.ends_with(r"\RunOnce"))
}

fn show_purpose(ui: &mut egui::Ui, entry: &Entry) {
    ui.strong("What it does");
    if let Some(task) = &entry.task {
        if let Some(description) = &task.description {
            ui.label(description);
            theme::muted(ui, "Description registered with Windows Task Scheduler");
        } else {
            ui.label("Task Scheduler runs the actions below when a configured trigger fires and its conditions are met.");
            theme::muted(ui, "This task has no readable purpose description.");
        }
        return;
    }
    let explanation = match entry.executable_name() {
        Some("firefox.exe") => "Opens Firefox automatically at Windows sign-in.",
        Some("msedge.exe") if display_name(entry) == "Microsoft Edge background launch" => {
            "Starts Edge in the background so it can open more quickly when you use it."
        }
        Some("amdow.exe") if entry.name == "AMDNoiseSuppression" => {
            "Starts AMD Noise Suppression, which reduces background sound in your audio."
        }
        _ if is_run_once(entry) => {
            "Registers the command below for one eligible sign-in. The program’s purpose is unavailable."
        }
        _ if entry.source == Source::Folder => {
            "Windows opens this Startup folder item when its configured user signs in. The item's purpose is unavailable."
        }
        _ if entry.actions.is_empty() => {
            "Windows has a sign-in entry. Its launch command and purpose are unavailable."
        }
        _ => {
            "Windows is configured to run the command below at sign-in. The program’s purpose is unavailable."
        }
    };
    ui.label(explanation);
}

fn show_configuration(ui: &mut egui::Ui, entry: &Entry) {
    ui.separator();
    ui.strong("Configured in");
    theme::muted(ui, entry.source.label());
    show_copyable(ui, &entry.location);
    if display_name(entry) != entry.name {
        ui.strong("Windows entry name");
        show_copyable(ui, &entry.name);
    }
    if entry.source != Source::Folder {
        ui.add_space(8.0);
        ui.strong(if entry.source == Source::Task {
            "Task actions"
        } else {
            "Launch command"
        });
        if entry.actions.is_empty() {
            theme::muted(ui, "Unavailable");
        }
        for action in &entry.actions {
            show_copyable(ui, action);
        }
    }
}

fn show_copyable(ui: &mut egui::Ui, text: &str) {
    ui.add(
        egui::Label::new(egui::RichText::new(text).monospace())
            .selectable(true)
            .wrap(),
    );
}

fn show_details(ctx: &egui::Context, entry: &Entry) -> DetailsAction {
    let name = display_name(entry);
    let modal = egui::Modal::new(egui::Id::new("startup launch details")).show(ctx, |ui| {
        ui.set_width((ctx.screen_rect().width() - 64.0).clamp(280.0, 580.0));
        ui.heading(name);
        ui.horizontal_wrapped(|ui| {
            show_status(ui, entry.state);
            theme::muted(ui, entry.trigger);
        });
        egui::ScrollArea::vertical()
            .max_height((ctx.screen_rect().height() - 155.0).clamp(160.0, 450.0))
            .show(ui, |ui| {
                show_purpose(ui, entry);
                match entry.state {
                    State::Configured => theme::muted(
                        ui,
                        "The entry is configured. Windows did not report whether it is enabled.",
                    ),
                    State::Unavailable => theme::muted(
                        ui,
                        "Windows could not read the enabled state for this entry.",
                    ),
                    _ => {}
                }
                if let Some(task) = &entry.task {
                    if task.enabled == Some(true) && !task.startup_trigger_enabled {
                        theme::muted(ui, "The task is enabled, but Windows did not report an enabled boot or sign-in trigger.");
                    }
                    theme::muted(ui, "The task can have additional account and run conditions.");
                }
                ui.add_space(8.0);
                ui.strong("Windows startup timing");
                if let Some(impact) = entry.impact {
                    ui.label(format!(
                        "{} ms reported delay · {} ms total",
                        impact.added_ms, impact.total_ms
                    ));
                    theme::muted(
                        ui,
                        format!(
                            "{} · Windows Diagnostics-Performance event 101 · Record {}",
                            timestamp(impact.logged_at),
                            impact.record
                        ),
                    );
                } else {
                    theme::muted(ui, "No timing available for this entry.");
                }
                ui.add_space(8.0);
                show_configuration(ui, entry);
            });
        ui.separator();
        let target = entry.task_target();
        let mut action = DetailsAction::None;
        if entry.source == Source::Task && target.is_none() {
            theme::muted(ui, "Use Windows Task Scheduler to manage this task or its individual triggers.");
        } else if is_run_once(entry) {
            theme::muted(ui, "This is a one-time sign-in entry. Look in the app’s settings for its startup controls.");
        } else if entry.source != Source::Task {
            theme::muted(ui, "The Windows Startup Apps switch controls automatic launch. You can still open the app yourself.");
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(target) = target {
                let label = if entry.task.as_ref().and_then(|task| task.enabled) == Some(true) {
                    "Review disable"
                } else {
                    "Review enable"
                };
                if ui.add(theme::primary(ui, label)).clicked() {
                    action = DetailsAction::Review(target);
                }
            } else if entry.source != Source::Task
                && !is_run_once(entry)
                && ui.add(theme::primary(ui, "Open Windows Startup Apps")).clicked()
            {
                action = DetailsAction::OpenSettings;
            }
            if ui.button("Close").clicked() {
                action = DetailsAction::Close;
            }
        });
        action
    });
    if modal.should_close() && matches!(modal.inner, DetailsAction::None) {
        DetailsAction::Close
    } else {
        modal.inner
    }
}

fn timestamp(time: OffsetDateTime) -> String {
    let time = time.to_offset(time::UtcOffset::UTC);
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        time.date(),
        time.hour(),
        time.minute(),
        time.second()
    )
}
