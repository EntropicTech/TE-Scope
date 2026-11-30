use crate::{
    Dashboard, GIB, Page,
    maintenance::value,
    show_drivers, show_storage,
    theme::{self, Tone},
};
use eframe::egui::{self, Color32, RichText, Ui};
use optimizer_core::{
    CheckStatus, DeviceStatus, Health, ScanRecord, SmartHealth, StorageInventory, bugchecks,
    health_alerts::Details,
};
use optimizer_windows::{
    manual,
    manual::Operation,
    schedule::{ScheduledScan, TaskState},
    tray,
};
use std::io;
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

const STALE_AFTER: Duration = Duration::days(7);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Assessment {
    Healthy,
    Attention,
    Partial,
    Incomplete,
    Unavailable,
}

impl Assessment {
    fn appearance(self, palette: theme::Palette) -> (&'static str, Color32) {
        match self {
            Self::Healthy => ("Windows checks passed", palette.success),
            Self::Attention => ("Attention needed", palette.warning),
            Self::Partial => ("Partial results", palette.warning),
            Self::Incomplete => ("No completion recorded", palette.warning),
            Self::Unavailable => ("No completed scan", palette.muted),
        }
    }
}

fn assessment(scan: Option<&ScanRecord>) -> Assessment {
    let Some(scan) = scan else {
        return Assessment::Unavailable;
    };
    let sfc = scan.sfc.as_ref().map(|result| result.status);
    let disks = scan.volumes.as_deref().unwrap_or_default();
    let issue = matches!(scan.health, Health::Repairable | Health::NonRepairable)
        || sfc.is_some_and(check_needs_attention)
        || disks
            .iter()
            .any(|volume| check_needs_attention(volume.result.status));
    if issue {
        Assessment::Attention
    } else if scan.completed_at.is_none() || scan.health == Health::InProgress {
        Assessment::Incomplete
    } else if scan.health != Health::Healthy
        || sfc != Some(CheckStatus::Clean)
        || disks.is_empty()
        || disks
            .iter()
            .any(|volume| volume.result.status != CheckStatus::Clean)
    {
        Assessment::Partial
    } else {
        Assessment::Healthy
    }
}

fn check_needs_attention(status: CheckStatus) -> bool {
    matches!(
        status,
        CheckStatus::IntegrityViolations | CheckStatus::PossibleFilesystemErrors
    )
}

impl Dashboard {
    pub(crate) fn open_health_alert(&mut self, finding: Details) {
        self.page = Page::Health;
        self.health_alert_history = None;
        self.health_alert = Some(finding);
        self.scroll_to_health_alert = true;
    }

    pub(crate) fn open_health_alert_history(&mut self) {
        self.page = Page::Health;
        self.health_alert_history = Some(tray::read_health_alert_history());
    }

    pub(crate) fn show_health_alert_history(&mut self, ctx: &egui::Context) {
        let Some(history) = &self.health_alert_history else {
            return;
        };
        let mut selected = None;
        let mut reload = false;
        let modal = egui::Modal::new(egui::Id::new("health alert history")).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 64.0).clamp(280.0, 540.0));
            ui.horizontal_wrapped(|ui| {
                ui.heading("Health alert history");
                reload = ui.button("Refresh history").clicked();
            });
            match history {
                Ok(entries) if entries.is_empty() => {
                    ui.label("No health alerts have been saved yet.");
                }
                Ok(entries) => {
                    egui::ScrollArea::vertical()
                        .max_height((ctx.screen_rect().height() - 160.0).clamp(150.0, 420.0))
                        .show(ui, |ui| {
                            for (index, entry) in entries.iter().enumerate() {
                                ui.push_id(index, |ui| {
                                    if index != 0 {
                                        ui.separator();
                                    }
                                    if ui.button(&entry.subject).clicked() {
                                        selected = Some(entry.clone());
                                    }
                                    ui.label(&entry.evidence);
                                    theme::muted(ui, alert_timestamp(entry.completed_at));
                                });
                            }
                        });
                }
                Err(error) => {
                    ui.label(format!("Health alert history could not be read. {error}"));
                }
            }
            ui.button("Close").clicked()
        });
        if let Some(finding) = selected {
            self.open_health_alert(finding);
            ctx.request_repaint();
        } else if modal.inner || modal.should_close() {
            self.health_alert_history = None;
        } else if reload {
            self.open_health_alert_history();
            ctx.request_repaint();
        }
    }

    pub(crate) fn show_health(&mut self, ui: &mut Ui) {
        theme::title(ui, "PC health");
        if let Some(finding) = &self.health_alert {
            let dismiss = theme::card(ui, |ui| {
                theme::status(ui, "From a health alert", Tone::Warning);
                ui.heading(&finding.subject);
                ui.label(&finding.evidence);
                theme::muted(ui, alert_timestamp(finding.completed_at));
                ui.button("Dismiss alert details").clicked()
            });
            if dismiss {
                self.health_alert = None;
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.worker_installed && self.manual_operation.is_none(),
                    theme::primary(ui, "Run scan now"),
                )
                .clicked()
            {
                self.request_operation(ui.ctx(), Operation::Scan);
            }
            if ui.button("Refresh results").clicked() {
                self.refresh_results();
                self.bugchecks.refresh(ui.ctx());
                self.worker_installed = manual::is_installed();
                self.schedule.refresh(ui.ctx());
            }
            if ui.button("Alert history").clicked() {
                self.open_health_alert_history();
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
        if !self.worker_installed {
            theme::muted(
                ui,
                "Install the Windows maintenance worker to run a scan here.",
            );
        }
        if !self.maintenance_message.is_empty() {
            ui.label(&self.maintenance_message);
        }
        theme::card(ui, |ui| self.health_overview(ui));
        theme::card(ui, |ui| self.health_findings(ui));
        theme::card(ui, |ui| self.windows_checks(ui));
        theme::card(ui, |ui| {
            theme::section(ui, "Priority drivers");
            let drivers = self.scans.evidence().and_then(|scan| scan.drivers.as_ref());
            if let Some(drivers) = drivers {
                let count = drivers.devices.len();
                theme::muted(
                    ui,
                    format!("{count} priority {}", plural(count, "device", "devices")),
                );
            } else {
                theme::muted(ui, "No driver inventory recorded.");
            }
            ui.collapsing("Driver inventory and warning controls", |ui| {
                show_drivers(ui, drivers, &mut self.device_mutes);
            });
            ui.separator();
            self.driver_updates.show(ui);
        });
        theme::card(ui, |ui| {
            theme::section(ui, "Drive health");
            let storage = self.scans.evidence().and_then(|scan| scan.storage.as_ref());
            if let Some(storage) = storage {
                let measured = storage
                    .drives
                    .iter()
                    .filter(|drive| !matches!(drive.smart, SmartHealth::Unavailable))
                    .count();
                let total = storage.drives.len();
                theme::muted(
                    ui,
                    format!("{measured} of {total} drives reported SMART health"),
                );
            } else {
                theme::muted(ui, "No drive inventory recorded.");
            }
            if let Some(disk) = ui
                .collapsing("SMART readings, self-tests, and storage events", |ui| {
                    show_storage(
                        ui,
                        storage,
                        &self.smart_test,
                        self.worker_installed,
                        self.manual_operation.is_none(),
                    )
                })
                .body_returned
                .flatten()
            {
                self.request_operation(ui.ctx(), Operation::SmartShort(disk));
            }
        });
    }

    fn health_overview(&mut self, ui: &mut Ui) {
        let completed = value(&self.scans.completed);
        let state = assessment(completed);
        let age = completed
            .and_then(|scan| scan.completed_at)
            .and_then(|time| scan_age(time, OffsetDateTime::now_utc()));
        let (label, color) = state.appearance(theme::palette(ui.ctx()));
        theme::muted(ui, "Last health scan");
        ui.label(RichText::new(label).size(22.0).strong().color(color));
        ui.horizontal_wrapped(|ui| {
            if let Some(finished) = completed.and_then(|scan| scan.completed_at) {
                theme::muted(ui, format!("Last completed {}", utc_stamp(finished)));
            } else {
                theme::muted(ui, "Last completed scan unavailable");
            }
            let task = self.schedule.result.as_ref().and_then(value);
            let next = match task {
                Some(task) if task.state == TaskState::Disabled => {
                    "Automatic scans disabled".into()
                }
                Some(task) if task.state == TaskState::Running => "Automatic scan running".into(),
                Some(task) if task.state == TaskState::Queued => "Automatic scan queued".into(),
                Some(task) if task.enabled_triggers == Some(false) => "Manual scans only".into(),
                Some(task) => task.next_local_start.map_or_else(
                    || "Next scheduled scan unavailable".into(),
                    |next| format!("Next scheduled {}", local_stamp(next)),
                ),
                _ => "Next scheduled scan unavailable".into(),
            };
            theme::muted(ui, next);
        });
        if completed.and_then(|scan| scan.completed_at).is_some() {
            match age {
                Some(age) if age >= STALE_AFTER => {
                    ui.label(
                        RichText::new(format!("Scan is due for a refresh · {}", age_label(age)))
                            .color(theme::palette(ui.ctx()).warning),
                    );
                }
                Some(_) => {}
                None => theme::muted(ui, "Scan age unavailable. Check the Windows clock."),
            }
        }
        if let Err(error) = &self.scans.completed {
            ui.label(format!("Could not read the completed scan. {error}"));
        }
        if let Some(attempt) = value(&self.scans.attempt) {
            ui.collapsing("Latest attempt · no completion recorded", |ui| {
                theme::muted(ui, format!("Started {}", utc_stamp(attempt.started_at)));
                if let Some(sfc) = &attempt.sfc {
                    ui.label(format!("SFC · {}", sfc.display()));
                }
                if let Some(volumes) = &attempt.volumes {
                    for volume in volumes {
                        ui.label(format!("{}: {}", volume.drive, volume.result.display()));
                    }
                }
                if attempt.sfc.is_none() && attempt.volumes.is_none() {
                    theme::muted(
                        ui,
                        "Windows check results have yet to be recorded for this attempt.",
                    );
                }
            });
        }
        if let Err(error) = &self.scans.attempt {
            ui.label(format!("Could not read the latest scan attempt. {error}"));
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(load) = self.cpu_load {
                theme::muted(ui, format!("Live CPU {load:.1}%"));
            }
            if let Some(memory) = &self.memory {
                theme::muted(
                    ui,
                    format!(
                        "RAM {:.1} of {:.1} GiB available",
                        memory.available_bytes as f64 / GIB,
                        memory.total_bytes as f64 / GIB
                    ),
                );
            }
        });
        self.show_scan_schedule(ui, state, age);
    }

    fn health_findings(&mut self, ui: &mut Ui) {
        theme::section(ui, "Needs attention");
        let mut findings = 0;
        let scan = self.scans.evidence();
        if let Some(scan) = scan {
            if matches!(scan.health, Health::Repairable | Health::NonRepairable) {
                findings += 1;
                let tone = if scan.health == Health::Repairable {
                    Tone::Warning
                } else {
                    Tone::Issue
                };
                finding(
                    ui,
                    "dism",
                    "Windows image",
                    scan.health.summary(),
                    tone,
                    |ui| {
                        theme::muted(ui, "Deployment Image Servicing and Management (DISM)");
                        if let Some(code) = scan.hresult {
                            ui.monospace(format!("Windows status 0x{:08X}", code as u32));
                        }
                    },
                );
            }
            if let Some(check) = &scan.sfc
                && check_needs_attention(check.status)
            {
                findings += 1;
                finding(
                    ui,
                    "sfc",
                    "System files",
                    check.status.summary(),
                    Tone::Issue,
                    |ui| {
                        ui.label(check.display());
                    },
                );
            }
            for volume in scan
                .volumes
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|volume| check_needs_attention(volume.result.status))
            {
                findings += 1;
                finding(
                    ui,
                    ("volume", volume.drive),
                    format!("{}: file system", volume.drive),
                    volume.result.status.summary(),
                    Tone::Warning,
                    |ui| {
                        ui.label(volume.result.display());
                    },
                );
            }
            for (index, device) in scan
                .drivers
                .iter()
                .flat_map(|drivers| &drivers.devices)
                .enumerate()
            {
                if !matches!(device.status, DeviceStatus::Problem { .. })
                    || self.device_mutes.is_muted(device)
                {
                    continue;
                }
                findings += 1;
                finding(
                    ui,
                    ("device", index),
                    device.name.as_deref().unwrap_or("Windows device"),
                    device.status.label(),
                    Tone::Warning,
                    |ui| {
                        theme::muted(ui, device.class.label());
                        ui.label(device.package_label());
                    },
                );
            }
            if let Some(storage) = &scan.storage {
                findings += storage_findings(ui, storage);
            }
        }
        let mut open = None;
        for crash in self.bugchecks.unread_crashes() {
            findings += 1;
            let (_, meaning, _) = bugchecks::explanation(crash.code);
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                theme::status(ui, "New bugcheck", Tone::Issue);
                ui.strong(meaning);
                theme::muted(ui, utc_stamp(crash.key.time));
                if ui.button("Open crash").clicked() {
                    open = Some(crash.key);
                }
            });
        }
        if findings == 0 {
            ui.label(if scan.is_some() {
                "No active findings in the available results."
            } else {
                "Run a scan to check for Windows, device, and drive findings."
            });
        }
        if let Some(scan) = scan {
            let missing_drivers = scan.drivers.as_ref().is_none_or(|drivers| {
                drivers.partial
                    || drivers.devices.is_empty()
                    || drivers
                        .devices
                        .iter()
                        .any(|device| device.status == DeviceStatus::Unavailable)
            });
            let missing_storage = scan.storage.as_ref().is_none_or(|storage| {
                storage.partial
                    || storage.drives.is_empty()
                    || storage
                        .drives
                        .iter()
                        .any(|drive| matches!(drive.smart, SmartHealth::Unavailable))
            });
            let missing_events = scan
                .storage
                .as_ref()
                .and_then(|storage| storage.recent_events.as_ref())
                .is_none_or(|events| events.partial);
            ui.horizontal_wrapped(|ui| {
                if missing_drivers {
                    theme::muted(ui, "Driver coverage incomplete");
                }
                if missing_storage {
                    theme::muted(ui, "Drive health coverage incomplete");
                }
                if missing_events {
                    theme::muted(ui, "Storage event coverage incomplete");
                }
            });
        }
        if let Some(key) = open {
            self.bugchecks.open_crash(ui.ctx(), key);
            self.page = Page::Bugchecks;
        }
    }

    fn windows_checks(&mut self, ui: &mut Ui) {
        theme::section(ui, "Windows checks");
        if let Some(scan) = self.scans.evidence() {
            if scan.completed_at.is_none() {
                theme::muted(ui, "Results recorded so far for the incomplete scan.");
            }
            let dism = match scan.health {
                Health::Healthy => ("Healthy", Tone::Success),
                Health::Repairable => ("Repairable damage", Tone::Warning),
                Health::NonRepairable => ("Damage reported", Tone::Issue),
                Health::InProgress => ("No result yet", Tone::Neutral),
                Health::Inconclusive => ("Inconclusive", Tone::Neutral),
            };
            ui.horizontal_wrapped(|ui| {
                check_label(
                    ui,
                    "Windows image",
                    dism,
                    "DISM checks the Windows component store.",
                );
                check_label(
                    ui,
                    "System files",
                    check_result(scan.sfc.as_ref().map(|check| check.status)),
                    "System File Checker (SFC) verifies protected Windows files.",
                );
                let disks = match scan.volumes.as_deref() {
                    Some([]) => ("No eligible volumes", Tone::Neutral),
                    Some(disks)
                        if disks
                            .iter()
                            .any(|disk| check_needs_attention(disk.result.status)) =>
                    {
                        ("Possible filesystem errors", Tone::Warning)
                    }
                    Some(disks)
                        if disks
                            .iter()
                            .all(|disk| disk.result.status == CheckStatus::Clean) =>
                    {
                        ("No issues reported", Tone::Success)
                    }
                    Some(_) => ("Partial or inconclusive", Tone::Warning),
                    None => ("Unavailable", Tone::Neutral),
                };
                check_label(
                    ui,
                    "File system",
                    disks,
                    "CHKDSK checks each eligible volume.",
                );
            });
            ui.collapsing("Check details", |ui| {
                if let Ok(stamp) = scan.started_at.format(&Rfc3339) {
                    theme::muted(ui, format!("Scan started {stamp}"));
                }
                ui.label(scan.health.summary());
                if let Some(code) = scan.hresult {
                    ui.label(format!("DISM Windows status 0x{:08X}", code as u32));
                }
                if let Some(result) = &scan.sfc {
                    ui.label(format!("SFC · {}", result.display()));
                }
                if let Some(volumes) = &scan.volumes {
                    for volume in volumes {
                        ui.label(format!("{}: {}", volume.drive, volume.result.display()));
                    }
                }
            });
        } else {
            theme::muted(ui, "Windows checks appear after a scan records a result.");
        }
        ui.collapsing("DISM repair", |ui| self.show_dism_repair(ui));
    }

    fn show_scan_schedule(&self, ui: &mut Ui, assessment: Assessment, age: Option<Duration>) {
        let schedule = self.schedule.result.as_ref().and_then(value);
        let headline = match &self.schedule.result {
            None => "Automatic scans · Checking schedule",
            Some(Ok(None)) => "Automatic scans · Task missing",
            Some(Err(_)) => "Automatic scans · Schedule unavailable",
            Some(Ok(Some(task))) => match task.state {
                TaskState::Disabled => "Automatic scans · Disabled",
                TaskState::Queued => "Automatic scans · Queued",
                TaskState::Running => "Automatic scans · Running",
                TaskState::Ready if task.enabled_triggers == Some(false) => {
                    "Automatic scans · Manual only"
                }
                TaskState::Ready if task.next_local_start.is_some() => {
                    "Automatic scans · Scheduled"
                }
                _ => "Automatic scans · Next run unavailable",
            },
        };
        egui::CollapsingHeader::new(headline)
            .id_salt("automatic-scan-details")
            .show(ui, |ui| {
                self.schedule_details(ui, assessment, age, schedule)
            });
    }

    fn schedule_details(
        &self,
        ui: &mut Ui,
        assessment: Assessment,
        age: Option<Duration>,
        schedule: Option<&ScheduledScan>,
    ) {
        match &self.schedule.result {
            None => theme::muted(ui, "Checking Windows Task Scheduler…"),
            Some(Ok(None)) => theme::muted(ui, "The automatic scan task is missing."),
            Some(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied => {
                theme::muted(
                    ui,
                    "Windows denied access to the task’s schedule. An administrator can review it in Task Scheduler.",
                );
            }
            Some(Err(error)) => {
                ui.label(format!("Schedule status unavailable. {error}"));
            }
            Some(Ok(Some(schedule))) => show_task(ui, schedule),
        }
        if self.schedule.checking() && self.schedule.result.is_some() {
            theme::muted(ui, "Refreshing schedule…");
        } else if let Some(checked) = self.schedule.checked_at {
            theme::muted(ui, format!("Schedule checked {}", utc_stamp(checked)));
        }
        let scan_requested = self
            .manual_operation
            .as_ref()
            .is_some_and(|(operation, _)| *operation == Operation::Scan);
        ui.label(
            RichText::new(next_action(
                assessment,
                age,
                schedule,
                self.worker_installed,
                scan_requested,
            ))
            .color(theme::palette(ui.ctx()).accent),
        );
    }
}

fn scan_age(completed: OffsetDateTime, now: OffsetDateTime) -> Option<Duration> {
    let age = now - completed;
    (!age.is_negative()).then_some(age)
}

fn age_label(age: Duration) -> String {
    for (value, unit, units) in [
        (age.whole_days(), "day", "days"),
        (age.whole_hours(), "hour", "hours"),
        (age.whole_minutes(), "minute", "minutes"),
    ] {
        if value > 0 {
            return format!("{value} {} ago", if value == 1 { unit } else { units });
        }
    }
    "Less than a minute ago".into()
}

fn utc_stamp(time: OffsetDateTime) -> String {
    let utc = time.to_offset(time::UtcOffset::UTC);
    format!("{} {:02}:{:02} UTC", utc.date(), utc.hour(), utc.minute())
}

fn local_stamp(time: time::PrimitiveDateTime) -> String {
    format!(
        "{} {:02}:{:02} local time",
        time.date(),
        time.hour(),
        time.minute()
    )
}

fn alert_timestamp(time: OffsetDateTime) -> String {
    let utc = time.to_offset(time::UtcOffset::UTC);
    format!(
        "Scan completed {} {:02}:{:02}:{:02} UTC",
        utc.date(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

fn show_task(ui: &mut Ui, task: &ScheduledScan) {
    let text = match task.state {
        TaskState::Disabled => "Automatic scans disabled in Task Scheduler.",
        TaskState::Queued => "Task Scheduler reports a queued scan.",
        TaskState::Running => "Task Scheduler reports a scan running.",
        TaskState::Ready if task.enabled_triggers == Some(false) => {
            "Manual only · no enabled schedule triggers."
        }
        TaskState::Ready if task.next_local_start.is_some() => "Automatic scan ready.",
        TaskState::Ready => "Next scheduled start unavailable.",
        TaskState::Unknown => "Task Scheduler state unavailable.",
    };
    ui.label(text);
    if let Some(next) = task.next_local_start {
        theme::muted(ui, format!("Next scheduled start {}", local_stamp(next)));
    }
    if task.state == TaskState::Disabled || task.enabled_triggers == Some(false) {
        return;
    }
    if task.requires_ac == Some(true) {
        let text = if task.on_battery == Some(true) {
            "On battery at the last check. Scheduled starts require AC power."
        } else {
            "Scheduled starts require AC power."
        };
        theme::muted(ui, text);
    }
    if task.requires_idle == Some(true) {
        theme::muted(ui, "Scheduled starts require Windows to detect idle time.");
    }
}

fn next_action(
    assessment: Assessment,
    age: Option<Duration>,
    task: Option<&ScheduledScan>,
    worker_installed: bool,
    scan_requested: bool,
) -> &'static str {
    if scan_requested || task.is_some_and(|task| task.state == TaskState::Running) {
        "Wait for the current scan, then refresh the result."
    } else if assessment == Assessment::Attention {
        "Review Windows checks for the reported issue."
    } else if !worker_installed {
        "Install the Windows maintenance worker to run a scan."
    } else if age.is_none_or(|age| age >= STALE_AFTER) {
        "Run a read-only scan to refresh the health result."
    } else if assessment == Assessment::Partial {
        "Review inconclusive Windows checks, then run a fresh scan."
    } else if task.is_some_and(|task| task.state == TaskState::Disabled) {
        "Enable the task in Windows Task Scheduler to resume automatic scans."
    } else if task
        .is_some_and(|task| task.enabled_triggers != Some(false) && task.on_battery == Some(true))
    {
        "Connect AC power to make the next scheduled scan eligible."
    } else if task.is_some_and(|task| task.next_local_start.is_some()) {
        "Review any device or drive findings below."
    } else {
        "Use Run scan now for an on-demand check."
    }
}

fn check_label(ui: &mut Ui, check: &str, (label, tone): (&str, Tone), help: &str) {
    ui.horizontal(|ui| {
        ui.strong(check);
        theme::status(ui, label, tone);
    })
    .response
    .on_hover_text(help);
}

fn check_result(status: Option<CheckStatus>) -> (&'static str, Tone) {
    match status {
        Some(CheckStatus::Clean) => ("No issues reported", Tone::Success),
        Some(CheckStatus::IntegrityViolations) => ("Integrity violations", Tone::Issue),
        Some(CheckStatus::PossibleFilesystemErrors) => {
            ("Possible filesystem errors", Tone::Warning)
        }
        Some(CheckStatus::Inconclusive) => ("Inconclusive", Tone::Neutral),
        None => ("Unavailable", Tone::Neutral),
    }
}

fn finding(
    ui: &mut Ui,
    id: impl std::hash::Hash,
    subject: impl Into<String>,
    evidence: impl Into<String>,
    tone: Tone,
    details: impl FnOnce(&mut Ui),
) {
    ui.separator();
    ui.push_id(id, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::status(
                ui,
                if matches!(tone, Tone::Issue) {
                    "Issue"
                } else {
                    "Warning"
                },
                tone,
            );
            ui.strong(subject.into());
            ui.label(evidence.into());
        });
        ui.collapsing("Details", details);
    });
}

fn storage_findings(ui: &mut Ui, storage: &StorageInventory) -> usize {
    let mut count = 0;
    for (index, drive) in storage.drives.iter().enumerate() {
        let warning = match &drive.smart {
            SmartHealth::Nvme { log } => log.critical_warning != 0,
            SmartHealth::WindowsPrediction { failure_predicted } => *failure_predicted,
            SmartHealth::Unavailable => false,
        };
        if warning {
            count += 1;
            finding(
                ui,
                ("smart", index),
                drive.label(),
                drive.smart.summary(),
                Tone::Issue,
                |ui| {
                    theme::muted(ui, format!("Observed {}", utc_stamp(storage.collected_at)));
                    if let SmartHealth::Nvme { log } = &drive.smart {
                        for (name, value) in log.readings() {
                            ui.label(format!("{name} · {value}"));
                        }
                    }
                },
            );
        }
    }
    if let Some(events) = &storage.recent_events
        && !events.events.is_empty()
    {
        count += 1;
        finding(
            ui,
            "storage events",
            "Recent storage events",
            format!("{} Windows log entries", events.events.len()),
            Tone::Warning,
            |ui| {
                theme::muted(ui, "These events can cover more than one drive.");
                for event in &events.events {
                    ui.label(event.description());
                    theme::muted(
                        ui,
                        format!(
                            "{} · {} · Event {} · Record {}",
                            utc_stamp(event.occurred_at),
                            event.provider,
                            event.event_id,
                            event.record_id
                        ),
                    );
                }
            },
        );
    }
    count
}

fn plural<'a>(count: usize, single: &'a str, multiple: &'a str) -> &'a str {
    if count == 1 { single } else { multiple }
}

#[cfg(test)]
mod tests {
    use super::*;
    use optimizer_core::{CheckResult, VolumeCheck};
    use time::OffsetDateTime;

    #[test]
    fn freshness_and_next_action_distinguish_stale_results_from_scheduler_state() {
        let last = OffsetDateTime::UNIX_EPOCH;
        let stale = scan_age(last, last + Duration::days(7));
        assert_eq!(age_label(stale.unwrap()), "7 days ago");
        assert_eq!(scan_age(last + Duration::days(1), last), None);
        assert_eq!(
            next_action(Assessment::Healthy, stale, None, true, false),
            "Run a read-only scan to refresh the health result."
        );
        let running = ScheduledScan {
            state: TaskState::Running,
            next_local_start: None,
            enabled_triggers: Some(true),
            requires_ac: Some(true),
            requires_idle: Some(true),
            on_battery: Some(false),
        };
        assert_eq!(
            next_action(Assessment::Healthy, stale, Some(&running), true, false),
            "Wait for the current scan, then refresh the result."
        );
    }

    #[test]
    fn windows_summary_requires_complete_checks_and_preserves_reported_issues() {
        let clean = CheckResult {
            status: CheckStatus::Clean,
            exit_code: Some(0),
            windows_error: None,
        };
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut scan = ScanRecord {
            schema_version: optimizer_core::SCHEMA_VERSION,
            started_at: now,
            completed_at: Some(now),
            health: Health::Healthy,
            hresult: Some(0),
            sfc: Some(clean.clone()),
            volumes: Some(vec![VolumeCheck {
                drive: 'C',
                result: clean,
            }]),
            drivers: None,
            storage: None,
            profile: None,
        };
        assert_eq!(assessment(None), Assessment::Unavailable);
        assert_eq!(assessment(Some(&scan)), Assessment::Healthy);
        scan.sfc = None;
        assert_eq!(assessment(Some(&scan)), Assessment::Partial);
        scan.completed_at = None;
        assert_eq!(assessment(Some(&scan)), Assessment::Incomplete);
        scan.health = Health::Repairable;
        assert_eq!(assessment(Some(&scan)), Assessment::Attention);
    }
}
