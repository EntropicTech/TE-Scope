use crate::{disk_usage::Usage, format_bytes, jobs, theme};
use eframe::egui;
use optimizer_windows::{
    cleanup::{self, Group, Outcome, Preview, RootStatus},
    work_control::WorkControl,
};
use std::{
    io, mem,
    sync::{Arc, mpsc::Receiver},
};

enum ResultPage {
    Preview(Preview),
    Cleaned(Vec<Outcome>),
}

#[derive(Default, PartialEq, Eq)]
enum View {
    #[default]
    Usage,
    QuickClean,
}

#[derive(Default)]
pub struct Cleanup {
    view: View,
    usage: Usage,
    preview: Option<Preview>,
    selected: Vec<bool>,
    pages: Vec<GroupPages>,
    confirmation: bool,
    job: Option<Receiver<io::Result<ResultPage>>>,
    control: Option<Arc<WorkControl>>,
    activity: &'static str,
    message: Option<String>,
    results: Vec<Outcome>,
}

#[derive(Clone, Default)]
struct GroupPages {
    roots: usize,
    files: usize,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Cleanup {
    pub fn poll(&mut self, minimized: bool) {
        self.usage.poll(minimized);
        if let Some(control) = &self.control {
            control.set_paused(minimized);
        }
        if let Some(result) = jobs::poll(&mut self.job) {
            let cancelled = self
                .control
                .take()
                .is_some_and(|control| control.cancelled());
            match result {
                Ok(ResultPage::Cleaned(outcomes)) => {
                    self.results = outcomes;
                    self.message = cancelled.then(|| "Cleanup stopped.".into());
                }
                _ if cancelled => self.message = Some("Cleanup preview cancelled.".into()),
                Ok(ResultPage::Preview(preview)) => {
                    self.selected = preview
                        .groups
                        .iter()
                        .map(Group::selected_by_default)
                        .collect();
                    self.pages = vec![GroupPages::default(); preview.groups.len()];
                    self.preview = Some(preview);
                }
                Err(error) => self.message = Some(error.to_string()),
            }
        }
    }

    fn cancel(&self) {
        if let Some(control) = &self.control {
            control.cancel();
        }
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        activity: &'static str,
        work: impl FnOnce(&WorkControl) -> io::Result<ResultPage> + Send + 'static,
    ) {
        let control = Arc::new(WorkControl::default());
        let worker_control = Arc::clone(&control);
        self.message = None;
        self.results.clear();
        match jobs::start(ctx, "quick-clean", move || work(&worker_control)) {
            Ok(job) => {
                self.job = Some(job);
                self.control = Some(control);
                self.activity = activity;
            }
            Err(error) => self.message = Some(error.to_string()),
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        theme::title(ui, "Disk Cleanup");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.view, View::Usage, "Disk Usage");
            ui.selectable_value(&mut self.view, View::QuickClean, "Quick Clean");
        });
        match self.view {
            View::Usage => {
                self.confirmation = false;
                self.usage.show(ui, self.job.is_some());
            }
            View::QuickClean => self.show_quick_clean(ui),
        }
    }

    fn show_quick_clean(&mut self, ui: &mut egui::Ui) {
        ui.label("Find temporary files and rebuildable app caches last modified at least seven days ago.");
        if ui
            .add_enabled(
                self.job.is_none() && !self.usage.busy(),
                theme::primary(ui, "Preview Quick Clean"),
            )
            .clicked()
        {
            self.preview = None;
            self.start(ui.ctx(), "Finding eligible files…", |cancel| {
                cleanup::preview(cancel).map(ResultPage::Preview)
            });
        }
        if self.job.is_some() {
            theme::status(ui, self.activity, theme::Tone::Accent);
            if ui.button("Stop").clicked() {
                self.cancel();
            }
        }
        if let Some(preview) = &self.preview {
            for ((group, selected), pages) in preview
                .groups
                .iter()
                .zip(&mut self.selected)
                .zip(&mut self.pages)
            {
                show_group(ui, group, selected, pages);
            }
            if self.selected.contains(&true) {
                let (count, size) = preview.groups.iter().zip(&self.selected).fold(
                    (0, 0_u64),
                    |(count, size), (group, &selected)| {
                        if selected {
                            (count + group.files(), size.saturating_add(group.bytes))
                        } else {
                            (count, size)
                        }
                    },
                );
                ui.strong(format!(
                    "Selected · {count} files · {} estimated",
                    format_bytes(size)
                ));
                ui.small("Cleaning permanently removes the selected files from this preview.");
                if ui
                    .add_enabled(
                        !self.usage.busy(),
                        theme::primary(ui, "Clean selected files"),
                    )
                    .clicked()
                {
                    self.confirmation = true;
                }
                let mut confirmed = false;
                if self.confirmation {
                    let modal = egui::Modal::new(egui::Id::new("confirm disk cleanup")).show(
                        ui.ctx(),
                        |ui| {
                            ui.heading("Permanently remove selected files?");
                            ui.label(format!("{count} files · {} estimated", format_bytes(size)));
                            for (group, _) in preview
                                .groups
                                .iter()
                                .zip(&self.selected)
                                .filter(|&(_, selected)| *selected)
                            {
                                ui.label(group.label);
                            }
                            ui.horizontal(|ui| {
                                confirmed = ui.button("Permanently remove files").clicked();
                                ui.button("Go back").clicked()
                            })
                            .inner
                        },
                    );
                    if confirmed || modal.inner || modal.should_close() {
                        self.confirmation = false;
                    }
                }
                if confirmed
                    && !self.usage.busy()
                    && let Some(preview) = self.preview.take()
                {
                    let selected = mem::take(&mut self.selected);
                    self.start(ui.ctx(), "Removing confirmed files…", move |cancel| {
                        Ok(ResultPage::Cleaned(cleanup::clean(
                            preview, &selected, cancel,
                        )))
                    });
                }
            } else {
                ui.small("Select a category with eligible files to clean.");
            }
        }
        if let Some(message) = &self.message {
            ui.label(message);
        }
        if !self.results.is_empty() {
            theme::card(ui, |ui| {
                theme::section(ui, "Cleanup results");
                for outcome in &self.results {
                    ui.strong(outcome.label);
                    ui.horizontal_wrapped(|ui| {
                        theme::status(
                            ui,
                            format!(
                                "Removed {} files · {} of file data",
                                outcome.removed,
                                format_bytes(outcome.estimated_bytes)
                            ),
                            if outcome.removed == 0 {
                                theme::Tone::Neutral
                            } else {
                                theme::Tone::Success
                            },
                        );
                        if outcome.skipped > 0 {
                            theme::status(
                                ui,
                                format!("Skipped {}", outcome.skipped),
                                theme::Tone::Warning,
                            );
                        }
                    });
                }
            });
        }
    }
}

fn show_group(ui: &mut egui::Ui, group: &Group, selected: &mut bool, pages: &mut GroupPages) {
    theme::card(ui, |ui| {
        ui.add_enabled_ui(!group.running && group.files() > 0, |ui| {
            let summary = if group.running {
                format!("{} · 0 eligible files", group.label)
            } else {
                format!(
                    "{} · {} files · {} estimated",
                    group.label,
                    group.files(),
                    format_bytes(group.bytes)
                )
            };
            ui.checkbox(selected, egui::RichText::new(summary).strong());
        });
        if group.running {
            theme::muted(
                ui,
                "App is running. Close it and preview again to clean this cache.",
            );
        }
        if group.partial {
            theme::status(ui, "Partial preview", theme::Tone::Warning);
            theme::muted(ui, "Some locations or files could not be checked.");
        }
        egui::CollapsingHeader::new("Locations and details").id_salt(group.label).show(ui, |ui| {
            ui.label(group.description());
            theme::muted(ui, "Last modified at least seven days ago. Changed files, files Windows won’t release, and diagnostics are kept.");
            let roots = group.roots();
            if roots.is_empty() { ui.label("No supported cache folders were found."); }
            const ROOTS_PER_PAGE: usize = 12;
            page_controls(ui, &mut pages.roots, roots.len(), ROOTS_PER_PAGE);
            for location in roots.iter().skip(pages.roots * ROOTS_PER_PAGE).take(ROOTS_PER_PAGE) {
                let status = match location.status {
                    RootStatus::Checked => "Checked",
                    RootStatus::Missing => "Folder absent",
                    RootStatus::Unavailable => "Unavailable",
                    RootStatus::Partial => "Partially checked",
                    RootStatus::AppRunning => "Skipped while app is running",
                };
                ui.label(format!("{status} · {}", location.path.display()));
            }
            egui::CollapsingHeader::new("Show eligible files").id_salt(group.label).show(ui, |ui| {
                if group.files() == 0 || group.running {
                    theme::muted(ui, "No files are eligible for cleanup in this category.");
                    return;
                }
                const FILES_PER_PAGE: usize = 25;
                page_controls(ui, &mut pages.files, group.files(), FILES_PER_PAGE);
                let mut last_root = None;
                for file in group.eligible_files(pages.files * FILES_PER_PAGE, FILES_PER_PAGE) {
                    if last_root != Some(file.root) {
                        ui.strong(file.root.display().to_string());
                        last_root = Some(file.root);
                    }
                    ui.label(format!("{} · {}", format_bytes(file.bytes), file.relative_path.display()));
                }
            });
        });
    });
}

pub(crate) fn page_controls(ui: &mut egui::Ui, page: &mut usize, count: usize, per_page: usize) {
    let pages = count.div_ceil(per_page).max(1);
    *page = (*page).min(pages - 1);
    if pages > 1 {
        ui.horizontal(|ui| {
            if ui
                .add_enabled(*page > 0, egui::Button::new("Previous"))
                .clicked()
            {
                *page -= 1;
            }
            let mut number = *page + 1;
            ui.add(
                egui::DragValue::new(&mut number)
                    .range(1..=pages)
                    .prefix("Page ")
                    .suffix(format!(" of {pages}")),
            )
            .on_hover_text("Click to enter a page number.");
            *page = number - 1;
            if ui
                .add_enabled(*page + 1 < pages, egui::Button::new("Next"))
                .clicked()
            {
                *page += 1;
            }
        });
    }
}
