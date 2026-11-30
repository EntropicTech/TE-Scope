use crate::{format_bytes, jobs, theme};
use eframe::egui::{self, Align2, Color32, FontId, Rect, Sense, Stroke, StrokeKind, Ui};
use optimizer_windows::{
    disk_usage::{self, FileSelection, Scan},
    work_control::WorkControl,
};
use std::{
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc::Receiver,
    },
};

const VISIBLE_TILES: usize = 28;
const FOLDERS_PER_PAGE: usize = 24;

#[derive(Default)]
pub struct Usage {
    drives: Option<io::Result<Vec<char>>>,
    target: Option<PathBuf>,
    job: Option<Receiver<io::Result<Scan>>>,
    active: Option<Arc<Active>>,
    result: Option<Scan>,
    view: FolderView,
    error: Option<String>,
}

#[derive(Default)]
struct FolderView {
    index: usize,
    largest_files: bool,
    folder_page: usize,
    file_page: usize,
    file_selection: Option<FileSelection>,
}

#[derive(Default)]
struct Active {
    control: WorkControl,
    visited: AtomicUsize,
}

impl Drop for Usage {
    fn drop(&mut self) {
        if let Some(active) = &self.active {
            active.control.cancel();
        }
    }
}

impl Usage {
    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn poll(&mut self, minimized: bool) {
        if let Some(active) = &self.active {
            active.control.set_paused(minimized);
        }
        let Some(result) = jobs::poll(&mut self.job) else {
            return;
        };
        self.active = None;
        match result {
            Ok(scan) => {
                self.result = Some(scan);
                self.view = FolderView::default();
            }
            Err(error) => {
                self.error = Some(format!("Could not scan the selected location. {error}"))
            }
        }
    }

    fn start(&mut self, ctx: &egui::Context, target: PathBuf) {
        let active = Arc::new(Active::default());
        let work = Arc::clone(&active);
        let repaint = ctx.clone();
        self.error = None;
        match jobs::start(ctx, "disk-usage", move || {
            disk_usage::scan(target, &work.control, |visited| {
                work.visited.store(visited, Ordering::Relaxed);
                repaint.request_repaint();
            })
        }) {
            Ok(job) => {
                self.job = Some(job);
                self.active = Some(active);
            }
            Err(error) => self.error = Some(format!("Could not start the scan. {error}")),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, cleanup_busy: bool) {
        let drives = self.drives.get_or_insert_with(disk_usage::fixed_drives);
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let enabled = self.job.is_none() && !cleanup_busy;
                ui.add_enabled_ui(enabled, |ui| {
                    let label = self.target.as_ref().and_then(|path| {
                        path.parent().is_none().then(|| path.display().to_string())
                    });
                    egui::ComboBox::from_id_salt("disk-usage-drive")
                        .selected_text(label.as_deref().unwrap_or("Choose drive"))
                        .show_ui(ui, |ui| {
                            if let Ok(drives) = drives {
                                for drive in drives.iter() {
                                    let root = format!("{drive}:\\");
                                    let path = PathBuf::from(&root);
                                    ui.selectable_value(&mut self.target, Some(path), root);
                                }
                            }
                        });
                    if ui.button("Choose folder").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_folder()
                    {
                        self.target = Some(path);
                    }
                });
            });
            if let Err(error) = drives {
                theme::muted(ui, format!("Drive list unavailable. {error}"));
            }
        });
        if let Some(target) = &self.target
            && self.result.as_ref().is_none_or(|scan| scan.root != *target)
        {
            ui.label(format!("Selected · {}", target.display()));
        }
        if ui
            .add_enabled(
                self.target.is_some() && !self.busy() && !cleanup_busy,
                theme::primary(ui, "Scan"),
            )
            .clicked()
            && let Some(target) = self.target.clone()
        {
            self.start(ui.ctx(), target);
        }
        if let Some(active) = &self.active {
            ui.horizontal_wrapped(|ui| {
                let stopping = active.control.cancelled();
                ui.label(format!(
                    "{} · {} entries inspected",
                    if stopping {
                        "Stopping scan…"
                    } else {
                        "Scanning…"
                    },
                    active.visited.load(Ordering::Relaxed)
                ));
                if ui
                    .add_enabled(!stopping, egui::Button::new("Stop scan"))
                    .clicked()
                {
                    active.control.cancel();
                }
            });
        }
        if let Some(error) = &self.error {
            ui.colored_label(theme::palette(ui.ctx()).issue, error);
        }
        if let Some(scan) = &self.result {
            show_scan(ui, scan, &mut self.view);
        }
    }
}

fn show_scan(ui: &mut Ui, scan: &Scan, view: &mut FolderView) {
    theme::card(ui, |ui| {
        theme::section(ui, "Last disk usage scan");
        ui.label(scan.root.display().to_string());
        let coverage = &scan.coverage;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format_bytes(scan.directories.directory(0).logical_bytes))
                    .size(22.0)
                    .color(theme::palette(ui.ctx()).accent)
                    .strong(),
            );
            theme::muted(ui, "Observed file size");
            if coverage.cancelled {
                theme::status(ui, "Stopped · Partial results", theme::Tone::Warning);
            } else if coverage.unavailable == 0 && coverage.links_or_placeholders == 0 {
                theme::status(ui, "Scan complete", theme::Tone::Success);
            } else {
                theme::status(ui, "Finished · Entries skipped", theme::Tone::Warning);
            }
        });
        ui.collapsing("Scan details", |ui| {
            let time = time::OffsetDateTime::from(scan.completed_at);
            theme::muted(
                ui,
                format!(
                    "{} {:02}:{:02}:{:02} UTC · {:.1} s · {} entries inspected · {} folders read",
                    time.date(),
                    time.hour(),
                    time.minute(),
                    time.second(),
                    scan.elapsed.as_secs_f64(),
                    coverage.entries,
                    scan.directories.folder_count(),
                ),
            );
            theme::muted(ui, "Hard links count for each name.");
            let size =
                |bytes: Option<u64>| bytes.map_or_else(|| "Unavailable".into(), format_bytes);
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "{}: available to you · {}",
                    scan.volume.drive,
                    size(scan.volume.available_bytes)
                ));
                ui.label(format!(
                    "Recycle Bin · {}",
                    size(scan.volume.recycle_bin_bytes)
                ));
            });
            for (count, label) in [
                (coverage.unavailable, "unavailable entries"),
                (
                    coverage.links_or_placeholders,
                    "links or placeholders skipped",
                ),
            ] {
                if count > 0 {
                    theme::muted(ui, format!("{count} {label}"));
                }
            }
        });
    });
    let current = view.index;
    let directory = scan.directories.directory(current);
    let mut next = None;
    theme::card(ui, |ui| {
        theme::section(ui, "Explore disk usage");
        let mut ancestors = Vec::new();
        let mut parent = Some(current);
        while let Some(index) = parent {
            ancestors.push(index);
            parent = scan.directories.directory(index).parent;
        }
        ui.horizontal_wrapped(|ui| {
            for index in ancestors.into_iter().rev() {
                let name = if index == 0 {
                    "Scan root"
                } else {
                    scan.directories.directory(index).name
                };
                if ui
                    .add_enabled(index != current, egui::Button::new(name))
                    .clicked()
                {
                    next = Some(index);
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut view.largest_files, false, "Folders");
            ui.selectable_value(&mut view.largest_files, true, "Largest files");
        });
        if view.largest_files {
            show_files(ui, scan, view);
            return;
        }
        ui.label(format!(
            "Files directly in this folder · {}",
            format_bytes(directory.directly_in_folder)
        ));
        if let Some(folder) = ui
            .collapsing("Folder map", |ui| show_treemap(ui, scan, current))
            .body_returned
            .flatten()
        {
            next = Some(folder);
        }
        super::cleanup::page_controls(
            ui,
            &mut view.folder_page,
            directory.children.len(),
            FOLDERS_PER_PAGE,
        );
        if directory.children.is_empty() {
            theme::muted(ui, "No subfolders observed here.");
            return;
        }
        table_header(ui);
        for &child in directory
            .children
            .iter()
            .skip(view.folder_page * FOLDERS_PER_PAGE)
            .take(FOLDERS_PER_PAGE)
        {
            let node = scan.directories.directory(child);
            ui.push_id(child, |ui| {
                table_row(ui, node.logical_bytes, directory.logical_bytes, |ui| {
                    if ui
                        .add(egui::Button::new(node.name).truncate())
                        .on_hover_text(node.name)
                        .clicked()
                    {
                        next = Some(child);
                    }
                });
            });
        }
    });
    if let Some(next) = next {
        *view = FolderView {
            index: next,
            largest_files: view.largest_files,
            ..FolderView::default()
        };
        ui.ctx().request_repaint();
    }
}

fn show_files(ui: &mut Ui, scan: &Scan, view: &mut FolderView) {
    const FILES_PER_PAGE: usize = 25;
    let folder = view.index;
    let directory = scan.directories.directory(folder);
    let count = directory.file_count;
    theme::muted(
        ui,
        format!("{count} observed files in this folder and its subfolders · Largest first"),
    );
    if count == 0 {
        return;
    }
    if view.file_selection.is_none() && folder != 0 {
        view.file_selection = scan.files.select_folder(&scan.directories, folder);
    }
    super::cleanup::page_controls(ui, &mut view.file_page, count, FILES_PER_PAGE);
    table_header(ui);
    for file in scan.files.page(
        view.file_selection.as_ref(),
        view.file_page * FILES_PER_PAGE,
        FILES_PER_PAGE,
    ) {
        let mut parts = Vec::new();
        let mut node = file.folder;
        while node != folder {
            let parent = scan.directories.directory(node);
            let Some(ancestor) = parent.parent else {
                break;
            };
            parts.push(parent.name);
            node = ancestor;
        }
        parts.reverse();
        let path = if parts.is_empty() {
            "In this folder".into()
        } else {
            parts.join("\\")
        };
        table_row(ui, file.logical_bytes, directory.logical_bytes, |ui| {
            ui.add(egui::Label::new(egui::RichText::new(file.name).strong()).truncate())
                .on_hover_text(file.name);
            let color = theme::palette(ui.ctx()).muted;
            ui.add(egui::Label::new(egui::RichText::new(&path).small().color(color)).truncate())
                .on_hover_text(&path);
        });
    }
}

fn table_columns(ui: &mut Ui, mut cell: impl FnMut(&mut Ui, usize)) {
    let width = ui.available_width();
    let gap = ui.spacing().item_spacing.x;
    let size = (width * 0.23).min(96.0);
    let share = (width * 0.25).min(160.0);
    ui.horizontal_top(|ui| {
        for (column, width) in [(width - size - share - gap * 2.0).max(0.0), size, share]
            .into_iter()
            .enumerate()
        {
            ui.allocate_ui_with_layout(
                egui::vec2(width, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(width);
                    cell(ui, column);
                },
            );
        }
    });
}

fn table_header(ui: &mut Ui) {
    table_columns(ui, |ui, column| {
        theme::muted(ui, ["Name", "Size", "Share of this folder"][column])
    });
}

fn table_row(ui: &mut Ui, bytes: u64, total: u64, mut name: impl FnMut(&mut Ui)) {
    ui.separator();
    table_columns(ui, |ui, column| match column {
        0 => name(ui),
        1 => {
            ui.monospace(format_bytes(bytes));
        }
        _ if total == 0 => theme::muted(ui, "Unavailable"),
        _ => {
            let share = bytes as f64 / total as f64;
            let label = if bytes > 0 && share < 0.001 {
                "<0.1%".into()
            } else {
                format!("{:.1}%", share * 100.0)
            };
            ui.small(label);
            ui.add(
                egui::ProgressBar::new(share as f32)
                    .desired_height(4.0)
                    .fill(theme::palette(ui.ctx()).accent),
            );
        }
    });
}

fn show_treemap(ui: &mut Ui, scan: &Scan, current: usize) -> Option<usize> {
    let folder = scan.directories.directory(current);
    if folder.logical_bytes == 0 {
        if folder.file_count > 0 {
            theme::muted(
                ui,
                "The observed files in this folder and its subfolders are empty.",
            );
        }
        return None;
    }
    let mut weights: Vec<_> = folder
        .children
        .iter()
        .take(VISIBLE_TILES)
        .filter_map(|&index| {
            let bytes = scan.directories.directory(index).logical_bytes;
            (bytes > 0).then_some((Some(index), bytes, ""))
        })
        .collect();
    let shown = weights
        .iter()
        .fold(folder.directly_in_folder, |sum, (_, bytes, _)| {
            sum.saturating_add(*bytes)
        });
    if shown < folder.logical_bytes {
        weights.push((None, folder.logical_bytes - shown, "Other folders"));
    }
    if folder.directly_in_folder > 0 {
        weights.push((None, folder.directly_in_folder, "Files here"));
    }
    weights.sort_by_key(|(_, bytes, _)| std::cmp::Reverse(*bytes));
    let (area, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 220.0), Sense::hover());
    let area_per_byte = f64::from(area.area()) / folder.logical_bytes as f64;
    let areas: Vec<_> = weights
        .iter()
        .map(|(_, bytes, _)| (*bytes as f64 * area_per_byte) as f32)
        .collect();
    let colors = theme::palette(ui.ctx());
    let charts = theme::chart_colors(theme::active_base(ui.ctx()));
    let tints = [
        charts.gpu,
        charts.memory,
        charts.cpu,
        charts.disk,
        charts.network,
        charts.power,
    ];
    let mut selected = None;
    for (index, rect) in rectangles(area, &areas).into_iter().enumerate() {
        if rect.width() <= 2.0 || rect.height() <= 2.0 {
            continue;
        }
        let (child, bytes, label) = weights[index];
        let label = child.map_or(label, |node| scan.directories.directory(node).name);
        let response = ui.interact(
            rect,
            ui.id().with((current, index)),
            if child.is_some() {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                child.is_some(),
                format!("{label} · {}", format_bytes(bytes)),
            )
        });
        let tint = tints[index % tints.len()];
        let channel = |base, color| ((u16::from(base) * 4 + u16::from(color)) / 5) as u8;
        let fill = Color32::from_rgb(
            channel(colors.surface.r(), tint.r()),
            channel(colors.surface.g(), tint.g()),
            channel(colors.surface.b(), tint.b()),
        );
        let painter = ui.painter_at(rect.shrink(1.0));
        painter.rect(
            rect.shrink(1.0),
            4.0,
            fill,
            Stroke::new(
                1.0_f32,
                if response.hovered() || response.has_focus() {
                    colors.accent
                } else {
                    tint
                },
            ),
            StrokeKind::Inside,
        );
        if rect.width() >= 44.0 && rect.height() >= 24.0 {
            painter.text(
                rect.left_top() + egui::vec2(6.0, 5.0),
                Align2::LEFT_TOP,
                label,
                FontId::proportional(13.0),
                colors.text,
            );
            if rect.height() >= 42.0 {
                painter.text(
                    rect.left_top() + egui::vec2(6.0, 23.0),
                    Align2::LEFT_TOP,
                    format_bytes(bytes),
                    FontId::proportional(11.0),
                    colors.text,
                );
            }
        }
        if response.clicked() {
            selected = child;
        }
        response.on_hover_text(format!("{label} · {}", format_bytes(bytes)));
    }
    selected
}

// Lay out the largest rectangles first and keep each strip as close to square as possible.
fn rectangles(mut room: Rect, areas: &[f32]) -> Vec<Rect> {
    let mut output = Vec::with_capacity(areas.len());
    let mut start = 0;
    while start < areas.len() && room.is_positive() {
        let wide = room.width() >= room.height();
        let side = room.width().min(room.height());
        let mut end = start + 1;
        let mut sum = areas[start];
        let worst = |total: f32, min: f32| {
            let thickness = total / side;
            (areas[start] / (thickness * thickness)).max(thickness * thickness / min)
        };
        while end < areas.len() && worst(sum + areas[end], areas[end]) <= worst(sum, areas[end - 1])
        {
            sum += areas[end];
            end += 1;
        }
        let thickness = if wide {
            (sum / side).min(room.width())
        } else {
            (sum / side).min(room.height())
        };
        if thickness <= 0.0 {
            break;
        }
        let mut cursor = room.min;
        for area in &areas[start..end] {
            let size = if wide {
                egui::vec2(thickness, (*area / thickness).min(room.bottom() - cursor.y))
            } else {
                egui::vec2((*area / thickness).min(room.right() - cursor.x), thickness)
            };
            output.push(Rect::from_min_size(cursor, size));
            if wide {
                cursor.y += size.y;
            } else {
                cursor.x += size.x;
            }
        }
        if wide {
            room.min.x += thickness;
        } else {
            room.min.y += thickness;
        }
        start = end;
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiles_have_proportional_non_overlapping_areas() {
        for size in [egui::vec2(500.0, 200.0), egui::vec2(200.0, 500.0)] {
            let viewport = Rect::from_min_size(egui::Pos2::ZERO, size);
            let expected = [60_000.0, 30_000.0, 9_999.0, 1.0];
            let tiles = rectangles(viewport, &expected);
            assert_eq!(tiles.len(), expected.len());
            for (index, tile) in tiles.iter().enumerate() {
                assert!(viewport.expand(0.01).contains_rect(*tile));
                assert!((tile.area() - expected[index]).abs() < 0.1);
                assert!(
                    tiles[..index]
                        .iter()
                        .all(|other| !other.intersect(*tile).is_positive())
                );
            }
        }
    }
}
