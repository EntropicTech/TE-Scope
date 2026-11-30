#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use optimizer_core::{
    DRIVER_AGE_NOTE, DeviceProblemKey, DeviceStatus, DismCheck, DriverClass, DriverDevice,
    DriverInventory, IncidentExport, ProfileRow, RepairReport, RepairState, SMART_NOTE,
    STORAGE_EVENT_DAYS, ScanRecord, SmartHealth, SmartTestReport, SmartTestState, StorageInventory,
};
use optimizer_windows::{
    CpuTimes, DISM_REPAIR_RECORD, PRODUCT_DIRECTORY, PhysicalMemory, SMART_TEST_RECORD, manual,
    manual::Operation, preferences as windows_preferences, state_directory, tray,
};
use std::{
    collections::HashSet,
    io,
    path::PathBuf,
    rc::Rc,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};
use time::format_description::well_known::Rfc3339;

mod appearance;
mod bugchecks;
mod capture;
mod charts;
mod cleanup;
mod dashboard_placement;
mod disk_usage;
mod driver_updates;
mod health;
mod jobs;
mod maintenance;
mod monitor;
mod monitor_cards;
mod monitor_layout;
mod network_activity;
mod preferences;
mod radeon_compare;
mod startup;
mod telemetry;
mod telemetry_labels;
mod telemetry_profiles;
mod telemetry_service;
mod theme;
mod timeline;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const GIB: f64 = 1_073_741_824.0;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let argument = args.next();
    if argument.as_deref() == Some(optimizer_windows::gpu_sensor_host::ARGUMENT.as_ref()) {
        optimizer_windows::gpu_sensor_host::run()?;
        return Ok(());
    }
    match argument.as_deref().and_then(|argument| argument.to_str()) {
        Some(telemetry_service::ARGUMENT) => telemetry_service::run()?,
        Some(tray::MONITOR_ARGUMENT) => {
            let profile = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .unwrap_or_default();
            let managed = args.any(|value| value == tray::MANAGED_ARGUMENT);
            monitor::run(telemetry_profiles::Profile::from_index(profile), managed)?;
        }
        Some(tray::DASHBOARD_ARGUMENT) => {
            run_dashboard(args.any(|value| value == tray::MANAGED_ARGUMENT))?;
        }
        _ if !tray::run()? => run_dashboard(false)?,
        _ => {}
    }
    Ok(())
}

fn run_dashboard(from_tray: bool) -> eframe::Result {
    let appearance_notification = Rc::new(appearance::ChangeNotification::default());
    let options = eframe::NativeOptions {
        event_loop_builder: Some(appearance_notification.hook()),
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 760.0])
            .with_min_inner_size([600.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        PRODUCT_DIRECTORY,
        options,
        Box::new(move |creation| {
            let placement = dashboard_placement::load();
            if let Some(placement) = placement {
                tray::restore_dashboard_placement(placement);
            }
            let appearance = appearance::Appearance::new(
                &creation.egui_ctx,
                Rc::clone(&appearance_notification),
            );
            let mut dashboard = Dashboard::new(appearance, appearance_notification);
            dashboard.managed = from_tray;
            dashboard.pending_placement = placement;
            dashboard.bugchecks.refresh(&creation.egui_ctx);
            dashboard.schedule.refresh(&creation.egui_ctx);
            if from_tray {
                tray::dashboard_ready();
            }
            Ok(Box::new(dashboard))
        }),
    )
}

struct Dashboard {
    managed: bool,
    pending_placement: Option<tray::DashboardPlacement>,
    state_root: io::Result<PathBuf>,
    scans: maintenance::ScanResults,
    schedule: maintenance::ScheduleStatus,
    repair: io::Result<Option<RepairReport>>,
    smart_test: io::Result<Option<SmartTestReport>>,
    device_mutes: DeviceMutes,
    driver_updates: driver_updates::DriverUpdates,
    previous_cpu: Option<CpuTimes>,
    cpu_load: Option<f64>,
    memory: Option<PhysicalMemory>,
    sampled_at: Option<Instant>,
    export: Option<IncidentExport>,
    message: String,
    worker_installed: bool,
    manual_operation: Option<(Operation, Receiver<io::Result<u32>>)>,
    maintenance_message: String,
    page: Page,
    profile_query: String,
    profile_rows: Vec<ProfileRow>,
    telemetry: telemetry::LiveTelemetry,
    network_activity: network_activity::NetworkView,
    bugchecks: bugchecks::Bugchecks,
    cleanup: cleanup::Cleanup,
    timeline: timeline::TimelineView,
    startup: startup::StartupView,
    recorder: capture::Recorder,
    radeon_comparison: radeon_compare::Comparison,
    appearance: appearance::Appearance,
    shell_events: Rc<appearance::ChangeNotification>,
    health_alert: Option<optimizer_core::health_alerts::Details>,
    health_alert_history: Option<io::Result<Vec<optimizer_core::health_alerts::Details>>>,
    scroll_to_health_alert: bool,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Page {
    Health,
    Profile,
    Telemetry,
    NetworkActivity,
    RadeonComparison,
    Bugchecks,
    Cleanup,
    Timeline,
    Startup,
    Appearance,
}

impl Dashboard {
    fn new(
        appearance: appearance::Appearance,
        shell_events: Rc<appearance::ChangeNotification>,
    ) -> Self {
        let mut dashboard = Self {
            managed: false,
            pending_placement: None,
            state_root: state_directory(),
            scans: maintenance::ScanResults::default(),
            schedule: maintenance::ScheduleStatus::default(),
            repair: Ok(None),
            smart_test: Ok(None),
            device_mutes: DeviceMutes::default(),
            driver_updates: driver_updates::DriverUpdates::default(),
            previous_cpu: None,
            cpu_load: None,
            memory: None,
            sampled_at: None,
            export: None,
            message: String::new(),
            worker_installed: manual::is_installed(),
            manual_operation: None,
            maintenance_message: String::new(),
            page: Page::Health,
            profile_query: String::new(),
            profile_rows: Vec::new(),
            telemetry: telemetry::LiveTelemetry::default(),
            network_activity: network_activity::NetworkView::default(),
            bugchecks: bugchecks::Bugchecks::default(),
            cleanup: cleanup::Cleanup::default(),
            timeline: timeline::TimelineView::default(),
            startup: startup::StartupView::default(),
            recorder: capture::Recorder::default(),
            radeon_comparison: radeon_compare::Comparison::default(),
            appearance,
            shell_events,
            health_alert: None,
            health_alert_history: None,
            scroll_to_health_alert: false,
        };
        dashboard.refresh_results();
        dashboard
    }

    fn request_operation(&mut self, ctx: &egui::Context, operation: Operation) {
        let (sender, receiver) = mpsc::channel();
        let ctx = ctx.clone();
        let thread = std::thread::Builder::new()
            .name("request-elevated-maintenance".into())
            .spawn(move || {
                let _ = sender.send(manual::run(operation));
                ctx.request_repaint();
            });
        match thread {
            Ok(_) => {
                self.manual_operation = Some((operation, receiver));
                self.maintenance_message = match operation {
                    Operation::Scan => "Scan requested. Check for a Windows approval prompt.",
                    Operation::DismRepair => "DISM repair check requested. Approve Windows elevation to start the fresh scan.",
                    Operation::SmartShort(_) => "SMART self-test requested. Approve Windows elevation to check drive support.",
                }.into();
            }
            Err(error) => {
                self.maintenance_message =
                    format!("Could not start the maintenance request. {error}")
            }
        }
    }

    fn check_manual_operation(&mut self, ctx: &egui::Context) {
        let Some((operation, receiver)) = &self.manual_operation else {
            return;
        };
        let name = match operation {
            Operation::Scan => "read-only scan",
            Operation::DismRepair => "DISM repair check",
            Operation::SmartShort(_) => "SMART self-test request",
        };
        self.maintenance_message = match receiver.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => format!("The {name} ended unexpectedly."),
            Ok(Ok(0)) => format!("The {name} finished."),
            Ok(Ok(code)) => {
                format!(
                    "The {name} worker exited with status {code}. See the latest recorded result below."
                )
            }
            Ok(Err(error)) => format!("Could not complete the {name}. {error}"),
        };
        self.manual_operation = None;
        self.refresh_results();
        self.schedule.refresh(ctx);
    }

    fn refresh_results(&mut self) {
        self.scans = maintenance::ScanResults::read(&self.state_root);
        self.profile_rows = self
            .scans
            .evidence()
            .map_or_else(Vec::new, ScanRecord::profile_rows);
        self.device_mutes
            .refresh(self.scans.evidence().and_then(|scan| scan.drivers.as_ref()));
        self.refresh_repair();
        self.refresh_smart_test();
    }

    fn refresh_repair(&mut self) {
        self.repair = read_result(&self.state_root, DISM_REPAIR_RECORD, RepairReport::read);
    }

    fn refresh_smart_test(&mut self) {
        self.smart_test = read_result(&self.state_root, SMART_TEST_RECORD, SmartTestReport::read);
    }

    fn sample(&mut self, ctx: &egui::Context) {
        if window_minimized(ctx) || self.page != Page::Health {
            self.previous_cpu = None;
            self.cpu_load = None;
            self.memory = None;
            self.sampled_at = None;
            return;
        }
        let elapsed = self
            .sampled_at
            .map(|time| time.elapsed())
            .unwrap_or(SAMPLE_INTERVAL);
        if elapsed < SAMPLE_INTERVAL {
            ctx.request_repaint_after(SAMPLE_INTERVAL - elapsed);
            return;
        }
        let current = CpuTimes::read().ok();
        self.cpu_load = current
            .zip(self.previous_cpu)
            .and_then(|(now, previous)| now.busy_since(previous));
        self.previous_cpu = current;
        self.memory = PhysicalMemory::read().ok();
        match self
            .manual_operation
            .as_ref()
            .map(|(operation, _)| operation)
        {
            Some(Operation::DismRepair) => self.refresh_repair(),
            Some(Operation::SmartShort(_)) => self.refresh_smart_test(),
            _ => {}
        }
        self.sampled_at = Some(Instant::now());
        ctx.request_repaint_after(SAMPLE_INTERVAL);
    }

    fn preview_incident(&mut self) {
        if let Some(scan) = self.scans.evidence() {
            match IncidentExport::from_scan_with_bugchecks(scan, self.bugchecks.history.as_ref()) {
                Ok(export) => {
                    self.message.clear();
                    self.export = Some(export);
                }
                Err(error) => self.message = format!("Export preview failed. {error}"),
            }
        }
    }

    fn preview_timeline(&mut self) {
        let Some(timeline) = &self.timeline.result else {
            return;
        };
        let scan = self.scans.evidence();
        match IncidentExport::from_timeline(scan, timeline) {
            Ok(export) => {
                self.message.clear();
                self.export = Some(export);
            }
            Err(error) => self.message = format!("Export preview failed. {error}"),
        }
    }

    fn preview_capture(&mut self) {
        let Some(capture) = &self.recorder.latest else {
            return;
        };
        let scan = self.scans.evidence();
        let timeline = self
            .timeline
            .result
            .as_ref()
            .filter(|_| self.recorder.include_timeline);
        match IncidentExport::from_capture(scan, timeline, capture) {
            Ok(export) => {
                self.message.clear();
                self.export = Some(export);
            }
            Err(error) => self.message = format!("Export preview failed. {error}"),
        }
    }

    fn show_profile(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            theme::title(ui, "System profile");
            if ui.button("Refresh result").clicked() {
                self.refresh_results();
                self.bugchecks.refresh(ui.ctx());
            }
            if ui
                .add_enabled(
                    self.scans.evidence().is_some(),
                    egui::Button::new("Preview incident export"),
                )
                .clicked()
            {
                self.preview_incident();
            }
        });
        let Some(profile) = self.scans.evidence().and_then(|scan| scan.profile.as_ref()) else {
            if let Some(error) = self.scans.error() {
                ui.label(format!("System profile is unavailable. {error}"));
                return;
            }
            ui.label("No system profile recorded. Run a scan from PC health to collect it.");
            return;
        };
        if let Ok(collected) = profile.collected_at.format(&Rfc3339) {
            theme::muted(ui, format!("Captured {collected} (UTC)"));
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Search profile");
            ui.add(
                egui::TextEdit::singleline(&mut self.profile_query)
                    .hint_text("e.g. BIOS, installed RAM, or NVMe"),
            );
            if !self.profile_query.is_empty() && ui.button("Clear").clicked() {
                self.profile_query.clear();
            }
        });
        if self.profile_query.trim().is_empty() {
            theme::card(ui, |ui| {
                theme::section(ui, "At a glance");
                let windows = [
                    profile.windows_edition.as_deref(),
                    profile.windows_release.as_deref(),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
                profile_field(
                    ui,
                    "Windows",
                    if windows.is_empty() {
                        "Edition and release unavailable"
                    } else {
                        &windows
                    },
                );
                if let Some(build) = &profile.windows_build {
                    profile_field(ui, "OS build", build);
                }
                profile_field(
                    ui,
                    "Processor",
                    profile.cpu_model.as_deref().unwrap_or("Unavailable"),
                );
                let memory = profile.installed_memory_bytes.map_or_else(
                    || "Unavailable".into(),
                    |bytes| format!("{:.1} GiB", bytes as f64 / GIB),
                );
                profile_field(ui, "Installed RAM", &memory);
                if let Some(model) = profile
                    .board_model
                    .as_deref()
                    .or(profile.system_model.as_deref())
                {
                    profile_field(
                        ui,
                        if profile.board_model.is_some() {
                            "Motherboard"
                        } else {
                            "System model"
                        },
                        model,
                    );
                }
            });
        }
        let mut section = "";
        for row in self
            .profile_rows
            .iter()
            .filter(|row| row.matches(&self.profile_query))
        {
            if section != row.section {
                if !section.is_empty() {
                    ui.separator();
                }
                section = row.section;
                ui.add_space(8.0);
                theme::section(ui, section);
            }
            profile_field(ui, &row.name, &row.value);
        }
        if section.is_empty() {
            ui.label("No profile fields match your search.");
        }
    }

    fn show_dism_repair(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.worker_installed
                && ui
                    .add_enabled(
                        self.manual_operation.is_none(),
                        egui::Button::new("Check for DISM repair"),
                    )
                    .clicked()
            {
                self.request_operation(ui.ctx(), Operation::DismRepair);
            }
        });
        match &self.repair {
            Ok(Some(report)) => show_repair_report(ui, report),
            Ok(None) => {
                ui.label("A fresh DISM scan and your confirmation are required before repair.");
            }
            Err(error) => {
                ui.label(format!("The DISM repair result is unavailable. {error}"));
            }
        }
    }

    fn show_export(&mut self, ctx: &egui::Context) {
        let Some(export) = &self.export else { return };
        let modal = egui::Modal::new(egui::Id::new("incident export")).show(ctx, |ui| {
            let bounds = ctx.screen_rect().size();
            ui.set_width((bounds.x - 72.0).min(695.0));
            theme::title(ui, "Incident export preview");
            egui::ScrollArea::both()
                .max_width(ui.available_width())
                .max_height((bounds.y * 0.58).min(465.0))
                .show(ui, |ui| {
                    ui.collapsing("summary.md", |ui| ui.monospace(&export.summary));
                    if !export.evidence.is_empty() {
                        ui.collapsing("scan.jsonl", |ui| ui.monospace(&export.evidence));
                    }
                    if let Some(timeline) = &export.timeline {
                        ui.collapsing("timeline.json", |ui| ui.monospace(timeline));
                    }
                    if let Some(telemetry) = &export.telemetry {
                        ui.collapsing("telemetry.json", |ui| ui.monospace(telemetry));
                    }
                    if let Some(crash) = &export.crash {
                        ui.collapsing("crash.json", |ui| ui.monospace(crash));
                    }
                    ui.collapsing("manifest.json", |ui| ui.monospace(&export.manifest));
                });
            if !self.message.is_empty() {
                ui.label(&self.message);
            }
            ui.horizontal(|ui| {
                if ui.add(theme::primary(ui, "Save ZIP")).clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("ZIP archive", &["zip"])
                        .set_file_name("windows-optimizer-incident.zip")
                        .save_file()
                {
                    self.message = match export.save_new(&path) {
                        Ok(()) => format!("Saved {}", path.display()),
                        Err(error) => format!("Could not save the archive. {error}"),
                    };
                }
                ui.button("Close preview").clicked()
            })
            .inner
        });
        if modal.inner || modal.should_close() {
            self.export = None;
        }
    }
}

fn profile_field(ui: &mut egui::Ui, name: &str, value: &str) {
    let label_width = (ui.available_width() * 0.33).min(190.0);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(label_width, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(label_width);
                theme::muted(ui, name);
            },
        );
        ui.vertical(|ui| {
            if value == "Unavailable" || value.starts_with("Unavailable in ") {
                theme::muted(ui, value);
            } else {
                ui.add(egui::Label::new(egui::RichText::new(value).strong()).selectable(true));
            }
        });
    });
}

fn show_storage(
    ui: &mut egui::Ui,
    storage: Option<&StorageInventory>,
    test: &io::Result<Option<SmartTestReport>>,
    worker_installed: bool,
    operation_available: bool,
) -> Option<u32> {
    let Some(storage) = storage else {
        ui.label("No drive health snapshot recorded. Run a scan to collect it.");
        show_smart_test(ui, test);
        return None;
    };
    if let Ok(collected) = storage.collected_at.format(&Rfc3339) {
        ui.small(format!("Observed {collected} (UTC)"));
    }
    ui.small(SMART_NOTE);
    if storage.partial {
        ui.label("Drive inventory coverage is partial.");
    }
    if storage.drives.is_empty() {
        ui.label("No disk interfaces returned.");
    }
    let mut requested_disk = None;
    for (index, drive) in storage.drives.iter().enumerate() {
        ui.horizontal_wrapped(|ui| {
            ui.strong(drive.label());
            if worker_installed
                && drive.bus.as_deref() == Some("NVMe")
                && let Some(number) = drive.disk_number
                && ui
                    .add_enabled(
                        operation_available,
                        egui::Button::new("Run short SMART self-test"),
                    )
                    .clicked()
            {
                requested_disk = Some(number);
            }
        });
        ui.label(drive.smart.summary());
        if let SmartHealth::Nvme { log } = &drive.smart {
            egui::CollapsingHeader::new("SMART readings")
                .id_salt(index)
                .show(ui, |ui| {
                    for (name, value) in log.readings() {
                        ui.label(format!("{name} · {value}"));
                    }
                });
        }
    }
    show_smart_test(ui, test);
    theme::section(
        ui,
        format!("Recent storage events · {STORAGE_EVENT_DAYS} days"),
    );
    ui.small("System log entries are shown without attribution to an individual disk.");
    match &storage.recent_events {
        None => {
            ui.label("Windows storage event lookup unavailable.");
        }
        Some(events) => {
            if events.partial {
                ui.label("Event results are partial or reached the collection limit.");
            }
            if events.events.is_empty() {
                ui.label("No matching storage events returned.");
            } else {
                ui.collapsing(
                    format!("{} matching System log events", events.events.len()),
                    |ui| {
                        for event in &events.events {
                            let timestamp = event.occurred_at.format(&Rfc3339).unwrap_or_default();
                            ui.label(format!(
                                "{timestamp} · {} · {} {} · {}",
                                event.severity(),
                                event.provider,
                                event.event_id,
                                event.description()
                            ));
                            ui.small(format!("System record {}", event.record_id));
                        }
                    },
                );
            }
        }
    }
    requested_disk
}

fn show_smart_test(ui: &mut egui::Ui, test: &io::Result<Option<SmartTestReport>>) {
    match test {
        Ok(Some(report)) => {
            ui.add_space(8.0);
            ui.strong("Latest SMART self-test");
            let model = report.model.as_deref().unwrap_or("Model unavailable");
            ui.label(format!("Disk {} · {model}", report.disk_number));
            ui.label(report.state.summary());
            if let Ok(updated) = report.updated_at.format(&Rfc3339) {
                ui.small(format!("Last recorded {updated} (UTC)"));
            }
            match report.state {
                SmartTestState::Running {
                    progress: Some(progress),
                } => {
                    ui.add(egui::ProgressBar::new(f32::from(progress) / 100.0).show_percentage());
                }
                SmartTestState::Finished { result_code } => {
                    ui.small(format!("NVMe self-test result code {result_code}"));
                }
                SmartTestState::StartNotConfirmed {
                    windows_error,
                    protocol_status,
                    protocol_error,
                } => {
                    if let Some(code) = windows_error {
                        ui.small(format!("Windows error {code}"));
                    }
                    if let Some(code) = protocol_status {
                        ui.small(format!("Windows storage protocol status 0x{code:X}"));
                    }
                    if let Some(code) = protocol_error.filter(|code| *code != 0) {
                        ui.small(format!("NVMe error 0x{code:X}"));
                    }
                }
                _ => {}
            }
        }
        Ok(None) => {}
        Err(error) => {
            ui.label(format!(
                "The SMART self-test result is unavailable. {error}"
            ));
        }
    }
}

#[derive(Default)]
struct DeviceMutes {
    muted: HashSet<DeviceProblemKey>,
    message: Option<String>,
}

impl DeviceMutes {
    fn refresh(&mut self, inventory: Option<&DriverInventory>) {
        self.muted.clear();
        self.message = None;
        for key in inventory
            .into_iter()
            .flat_map(|inventory| &inventory.devices)
            .filter_map(DriverDevice::problem_key)
        {
            match windows_preferences::device_warning_muted(key) {
                Ok(true) => {
                    self.muted.insert(key);
                }
                Ok(false) => {}
                Err(error) => {
                    self.message = Some(format!(
                        "Could not load a device warning preference. {error}"
                    ));
                }
            }
        }
    }

    fn is_muted(&self, device: &DriverDevice) -> bool {
        device
            .problem_key()
            .is_some_and(|key| self.muted.contains(&key))
    }

    fn set(&mut self, key: DeviceProblemKey, muted: bool) {
        if let Err(error) = windows_preferences::set_device_warning_muted(key, muted) {
            self.message = Some(format!(
                "Could not save the device warning preference. {error}"
            ));
            return;
        }
        if muted {
            self.muted.insert(key);
        } else {
            self.muted.remove(&key);
        }
        self.message = None;
    }
}

fn show_drivers(ui: &mut egui::Ui, inventory: Option<&DriverInventory>, mutes: &mut DeviceMutes) {
    let Some(inventory) = inventory else {
        ui.label("No driver inventory recorded. Run a scan to collect it.");
        return;
    };
    if let Ok(collected) = inventory.collected_at.format(&Rfc3339) {
        ui.small(format!("Observed {collected} (UTC)"));
    }
    ui.small(DRIVER_AGE_NOTE);
    if inventory.partial {
        theme::status(ui, "Partial inventory coverage", theme::Tone::Warning);
    }
    let issues = inventory
        .devices
        .iter()
        .enumerate()
        .filter(|(_, device)| matches!(device.status, DeviceStatus::Problem { .. }));
    let muted_count = issues
        .clone()
        .filter(|(_, device)| mutes.is_muted(device))
        .count();
    let active_count = issues.clone().count() - muted_count;
    let mut change = None;
    if inventory.devices.is_empty() {
        ui.label("No priority devices returned.");
    } else if active_count == 0 && muted_count == 0 {
        ui.label("No Windows device problem codes reported in the collected inventory.");
    } else if active_count == 0 {
        ui.label("No unmuted device warnings in the collected inventory.");
    } else {
        theme::section(ui, format!("Device warnings ({active_count})"));
        for (index, device) in issues.clone().filter(|(_, device)| !mutes.is_muted(device)) {
            if let Some(key) = warning_row(ui, index, device, false) {
                change = Some((key, true));
            }
        }
    }
    if muted_count > 0 {
        egui::CollapsingHeader::new(format!("Muted device warnings ({muted_count})"))
            .id_salt("muted device warnings")
            .show(ui, |ui| {
                for (index, device) in issues.filter(|(_, device)| mutes.is_muted(device)) {
                    if let Some(key) = warning_row(ui, index, device, true) {
                        change = Some((key, false));
                    }
                }
            });
    }
    if let Some((key, muted)) = change {
        mutes.set(key, muted);
        ui.ctx().request_repaint();
    }
    if let Some(message) = &mutes.message {
        ui.label(message);
    }
    for class in [
        DriverClass::Display,
        DriverClass::StorageController,
        DriverClass::Network,
        DriverClass::System,
        DriverClass::Other,
    ] {
        let mut devices = inventory
            .devices
            .iter()
            .filter(|device| device.class == class)
            .peekable();
        if devices.peek().is_none() {
            continue;
        }
        egui::CollapsingHeader::new(class.label())
            .default_open(class == DriverClass::Display)
            .show(ui, |ui| {
                for device in devices {
                    ui.strong(
                        device
                            .name
                            .as_deref()
                            .unwrap_or("Device description unavailable"),
                    );
                    theme::muted(ui, device.package_label());
                    let status = device.status.label();
                    if mutes.is_muted(device) {
                        theme::muted(ui, format!("{status} · Warning muted"));
                    } else if matches!(device.status, DeviceStatus::Problem { .. }) {
                        theme::status(ui, status, theme::Tone::Warning);
                    } else {
                        theme::muted(ui, status);
                    }
                    ui.add_space(4.0);
                }
            });
    }
}

fn warning_row(
    ui: &mut egui::Ui,
    index: usize,
    device: &DriverDevice,
    muted: bool,
) -> Option<DeviceProblemKey> {
    ui.push_id(("device warning", index), |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong(
                device
                    .name
                    .as_deref()
                    .unwrap_or("Device description unavailable"),
            );
            theme::muted(ui, device.class.label());
            theme::status(
                ui,
                device.status.label(),
                if muted {
                    theme::Tone::Neutral
                } else {
                    theme::Tone::Warning
                },
            );
            let key = device.problem_key();
            let action = if muted { "Unmute" } else { "Mute" };
            let button = ui.add_enabled(key.is_some(), egui::Button::new(action));
            if key.is_none() {
                button.on_disabled_hover_text(
                    "Device identity unavailable in this scan. Run a fresh scan to try again.",
                );
                None
            } else {
                key.filter(|_| button.clicked())
            }
        })
        .inner
    })
    .inner
}

impl Page {
    fn label(self) -> &'static str {
        match self {
            Self::Health => "PC health",
            Self::Telemetry => "Live telemetry",
            Self::NetworkActivity => "Network & Firewall",
            Self::RadeonComparison => "GPU capture comparison",
            Self::Profile => "System profile",
            Self::Bugchecks => "Bugcheck Analyzer",
            Self::Cleanup => "Disk Cleanup",
            Self::Timeline => "Incident timeline",
            Self::Startup => "Startup & Sign-in",
            Self::Appearance => "Appearance",
        }
    }
}

const MONITOR_PAGES: [Page; 5] = [
    Page::Health,
    Page::Telemetry,
    Page::NetworkActivity,
    Page::RadeonComparison,
    Page::Profile,
];
const TOOL_PAGES: [Page; 5] = [
    Page::Bugchecks,
    Page::Cleanup,
    Page::Timeline,
    Page::Startup,
    Page::Appearance,
];
const SIDEBAR_MIN_WIDTH: f32 = 940.0;

impl Dashboard {
    fn nav_item(&mut self, ui: &mut egui::Ui, page: Page, sidebar: bool) {
        let selected = self.page == page;
        let label = egui::RichText::new(page.label());
        let button =
            egui::Button::new(if selected { label.strong() } else { label }).selected(selected);
        let response = if sidebar {
            ui.add_sized([ui.available_width(), 32.0], button)
        } else {
            ui.add(button)
        };
        if response.clicked() && self.page != page {
            self.page = page;
            if page == Page::Bugchecks {
                self.bugchecks.open_page(ui.ctx());
            }
            if page == Page::Startup {
                self.startup.open_page(ui.ctx());
            }
            if page == Page::Health {
                self.refresh_results();
                self.schedule.refresh(ui.ctx());
            }
        }
    }

    fn navigation(&mut self, ctx: &egui::Context) {
        let sidebar = theme::palette(ctx).sidebar;
        if ctx.screen_rect().width() >= SIDEBAR_MIN_WIDTH {
            egui::SidePanel::left("dashboard navigation")
                .exact_width(202.0)
                .resizable(false)
                .frame(theme::panel(sidebar, 14))
                .show(ctx, |ui| {
                    ui.heading("TE Windows Optimizer");
                    ui.add_space(14.0);
                    theme::muted(ui, "Monitor");
                    for page in MONITOR_PAGES {
                        self.nav_item(ui, page, true);
                    }
                    ui.add_space(10.0);
                    theme::muted(ui, "Tools");
                    for page in TOOL_PAGES {
                        self.nav_item(ui, page, true);
                    }
                });
        } else {
            egui::TopBottomPanel::top("dashboard navigation")
                .frame(theme::panel(sidebar, 10))
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for page in MONITOR_PAGES.into_iter().chain(TOOL_PAGES) {
                            self.nav_item(ui, page, false);
                        }
                    });
                });
        }
    }

    fn show_page(&mut self, ui: &mut egui::Ui, telemetry_visible: bool) {
        match self.page {
            Page::Health => self.show_health(ui),
            Page::Profile => self.show_profile(ui),
            Page::Cleanup => self.cleanup.show(ui),
            Page::RadeonComparison => self.radeon_comparison.show(ui),
            Page::Appearance => self.appearance.show(ui),
            Page::Startup => self.startup.show(ui),
            Page::NetworkActivity => self.network_activity.show(ui),
            Page::Bugchecks => {
                if let Some(anchor) = self.bugchecks.show(ui) {
                    if self.timeline.around_restart(ui.ctx(), anchor) {
                        self.message.clear();
                        self.page = Page::Timeline;
                    } else {
                        self.message = "The timeline could not start. If a collection is running, try again when it finishes.".into();
                    }
                }
                let drivers = self.scans.evidence().and_then(|scan| scan.drivers.as_ref());
                if let Some(result) = self.bugchecks.take_export(drivers) {
                    match result {
                        Ok(export) => {
                            self.message.clear();
                            self.export = Some(export);
                        }
                        Err(error) => self.message = format!("Export preview failed. {error}"),
                    }
                }
            }
            Page::Timeline => {
                if self.timeline.show(ui) {
                    self.preview_timeline();
                }
            }
            Page::Telemetry => {
                ui.horizontal_wrapped(|ui| {
                    theme::title(ui, "Live telemetry");
                    if ui.button("Pop out telemetry").clicked()
                        && let Err(error) =
                            tray::open_monitor(self.telemetry.profile().index(), self.managed)
                    {
                        self.message = format!("Could not open the telemetry monitor. {error}");
                    }
                    if ui.button("Compare saved captures").clicked() {
                        self.page = Page::RadeonComparison;
                        ui.ctx().request_repaint();
                    }
                });
                egui::CollapsingHeader::new("Telemetry capture").show(ui, |ui| {
                    theme::card(ui, |ui| {
                        if self.recorder.show(
                            ui,
                            self.timeline.result.is_some(),
                            self.telemetry.profile(),
                            self.telemetry.selected_radeon(),
                        ) {
                            self.preview_capture();
                        }
                    });
                });
                self.telemetry.show(ui, telemetry_visible, None, false);
            }
        }
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
    }
}

impl eframe::App for Dashboard {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(placement) = self.pending_placement.take() {
            // Win32 delivers the destination display's DPI change during the initial move.
            // Reapply any adjusted size once the dashboard starts processing its frames.
            tray::restore_dashboard_placement(placement);
        }
        let window_visible = !window_minimized(ctx);
        self.appearance.refresh(ctx);
        match self.shell_events.take_health_request() {
            Some(tray::HealthRequest::Finding) => {
                if let Ok(finding) = tray::read_health_alert() {
                    self.open_health_alert(finding);
                    self.refresh_results();
                }
            }
            Some(tray::HealthRequest::History) => self.open_health_alert_history(),
            None => {}
        }
        self.check_manual_operation(ctx);
        self.schedule.poll();
        self.bugchecks.poll();
        self.cleanup.poll(!window_visible);
        self.timeline.poll();
        self.startup.poll(ctx);
        self.driver_updates.poll();
        self.navigation(ctx);
        self.network_activity
            .update(ctx, window_visible && self.page == Page::NetworkActivity);

        self.sample(ctx);
        let telemetry_visible = self.page == Page::Telemetry && window_visible;
        let poll_recording = window_visible && self.recorder.active();
        if let Some(snapshot) = self.telemetry.update(
            ctx,
            telemetry_visible,
            true,
            poll_recording,
            self.recorder.take_action(),
        ) {
            self.recorder.update(snapshot);
        } else if self.telemetry.disconnected() {
            self.recorder.disconnected();
        }

        egui::CentralPanel::default()
            .frame(theme::panel(theme::palette(ctx).canvas, 18))
            .show(ctx, |ui| {
                self.recorder.show_status(ui);
                let mut scroll = egui::ScrollArea::vertical().id_salt(self.page);
                if std::mem::take(&mut self.scroll_to_health_alert) {
                    scroll = scroll.vertical_scroll_offset(0.0);
                }
                scroll.show(ui, |ui| self.show_page(ui, telemetry_visible));
            });
        self.telemetry.show_inspection(ctx);
        self.show_export(ctx);
        self.show_health_alert_history(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        dashboard_placement::save();
    }
}

fn read_result<T>(
    root: &io::Result<PathBuf>,
    file_name: &str,
    read: impl FnOnce(&std::path::Path) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let root = root
        .as_ref()
        .map_err(|error| io::Error::other(error.to_string()))?;
    match read(&root.join(file_name)) {
        Ok(record) => Ok(Some(record)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn show_repair_report(ui: &mut egui::Ui, report: &RepairReport) {
    let (label, preflight) = match report.state {
        RepairState::Checking => ("Running a fresh full DISM scan", None),
        RepairState::NotEligible { preflight } => ("Repair was not started", Some(preflight)),
        RepairState::AwaitingConfirmation { preflight } => (
            "Waiting for confirmation in the Windows dialog",
            Some(preflight),
        ),
        RepairState::Declined { preflight } => ("Repair declined", Some(preflight)),
        RepairState::ConfirmationExpired { preflight } => (
            "Confirmation expired. Start a new repair check.",
            Some(preflight),
        ),
        RepairState::ConfirmationUnavailable { preflight, .. } => (
            "Windows could not show the confirmation dialog",
            Some(preflight),
        ),
        RepairState::Restoring { preflight } => {
            ("Restoring the Windows component store", Some(preflight))
        }
        RepairState::Verifying { preflight, .. } => {
            ("Verifying with a full DISM scan", Some(preflight))
        }
        RepairState::Completed {
            preflight,
            restore,
            verification,
        } => {
            let label = if restore.restart_required() {
                "Windows requests a restart. Run a fresh scan afterward."
            } else if restore.succeeded() && verification.is_healthy() {
                "Repair verified. The component store is healthy."
            } else {
                "Repair requires review"
            };
            (label, Some(preflight))
        }
    };
    if report.completed_at.is_none() {
        ui.label(format!("Last recorded stage · {label}"));
    } else {
        ui.label(label);
    }
    if let Ok(started) = report.started_at.format(&Rfc3339) {
        ui.small(format!("Started {started} (UTC)"));
    }
    if let Some(completed) = report
        .completed_at
        .and_then(|time| time.format(&Rfc3339).ok())
    {
        ui.small(format!("Completed {completed} (UTC)"));
    }
    if let Some(check) = preflight {
        show_dism_check(ui, "Fresh scan", check);
    }
    match report.state {
        RepairState::ConfirmationUnavailable {
            windows_error: Some(code),
            ..
        } => {
            ui.small(format!("Windows dialog error {code}"));
        }
        RepairState::Verifying { restore, .. } | RepairState::Completed { restore, .. } => {
            ui.small(format!("Restore · {}", dism_status(restore.hresult)));
            if let Some(code) = restore.cleanup_hresult {
                ui.small(format!("Restore cleanup · {}", dism_status(Some(code))));
            }
        }
        _ => {}
    }
    if let RepairState::Completed { verification, .. } = report.state {
        show_dism_check(ui, "Verification scan", verification);
    }
}

fn format_bytes(count: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    match count {
        0..KIB => format!("{count} B"),
        KIB..MIB => format!("{:.1} KiB", count as f64 / KIB as f64),
        MIB..GIB => format!("{:.1} MiB", count as f64 / MIB as f64),
        _ => format!("{:.1} GiB", count as f64 / GIB as f64),
    }
}

fn show_dism_check(ui: &mut egui::Ui, label: &str, check: DismCheck) {
    ui.small(format!(
        "{label} · {} · {}",
        check.health.summary(),
        dism_status(check.hresult)
    ));
}

fn dism_status(hresult: Option<i32>) -> String {
    hresult.map_or_else(
        || "Windows status unavailable".into(),
        |code| format!("Windows status 0x{:08X}", code as u32),
    )
}

fn window_minimized(ctx: &egui::Context) -> bool {
    ctx.input(|input| input.viewport().minimized.unwrap_or(false))
}

#[cfg(test)]
mod feature_view_tests {
    use super::*;
    use optimizer_core::bugchecks::{CrashEvent, DumpStatus, EventKey, Source, history};

    #[test]
    fn crash_and_cleanup_views_render_their_entry_points_without_a_desktop() {
        let mut crashes = bugchecks::Bugchecks::default();
        crashes.history = Some(history(
            vec![CrashEvent {
                key: EventKey {
                    record: 1,
                    time: time::OffsetDateTime::UNIX_EPOCH,
                },
                source: Source::BugcheckReport,
                code: Some(0x9f),
                dump: DumpStatus::Missing,
            }],
            Vec::new(),
            Vec::new(),
            false,
        ));
        assert_eq!(crashes.unread_crashes().count(), 1);
        let mut cleanup = cleanup::Cleanup::default();
        let mut timeline = timeline::TimelineView::default();
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                crashes.show(ui);
                cleanup.show(ui);
                timeline.show(ui);
            });
        });
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|paint| match &paint.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        for expected in [
            "A driver did not complete a power-state transition.",
            "Confirmed blue screen",
            "0x0000009F",
            "New bugcheck",
            "Collect nearby evidence",
            "Preview incident export",
            "Other local dumps and debugger setup",
            "Disk Cleanup",
            "Quick Clean",
            "Choose folder",
            "Collect timeline",
        ] {
            assert!(
                labels.iter().any(|label| label.contains(expected)),
                "missing {expected}"
            );
        }
        assert!(
            !labels
                .iter()
                .any(|label| label.contains("DRIVER_POWER_STATE_FAILURE"))
        );
    }
}
