use crate::{jobs, telemetry_labels::gpu_model, theme};
use eframe::egui;
use optimizer_core::radeon_compare::{Metric, Reading, Run};
use std::{io, sync::mpsc::Receiver};

#[derive(Default)]
pub struct Comparison {
    baseline: Slot,
    tuned: Slot,
}

#[derive(Default)]
struct Slot {
    file_name: String,
    run: Option<Run>,
    pending: Option<Receiver<io::Result<Run>>>,
    error: Option<io::Error>,
}

impl Comparison {
    pub fn show(&mut self, ui: &mut egui::Ui) {
        theme::title(ui, "GPU capture comparison");
        theme::muted(
            ui,
            "Choose two GPU Undervolt ZIPs. For a useful comparison, record the same workload on the same GPU at both settings.",
        );
        self.baseline.poll();
        self.tuned.poll();
        let show_model = !self
            .baseline
            .run
            .as_ref()
            .zip(self.tuned.run.as_ref())
            .is_some_and(|(left, right)| left.model == right.model);
        if ui.available_width() >= 540.0 {
            ui.columns_const(|[baseline, tuned]| {
                self.baseline
                    .show(baseline, "Baseline", "Choose baseline ZIP", show_model);
                self.tuned
                    .show(tuned, "Tuned run", "Choose tuned ZIP", show_model);
            });
        } else {
            self.baseline
                .show(ui, "Baseline", "Choose baseline ZIP", show_model);
            self.tuned
                .show(ui, "Tuned run", "Choose tuned ZIP", show_model);
        }
        let (Some(baseline), Some(tuned)) = (&self.baseline.run, &self.tuned.run) else {
            return;
        };
        theme::card(ui, |ui| {
            if baseline.model == tuned.model {
                ui.horizontal_wrapped(|ui| {
                    theme::muted(ui, "GPU");
                    ui.strong(gpu_model(&baseline.model))
                        .on_hover_text(&baseline.model);
                });
            } else {
                theme::status(
                    ui,
                    "Different Radeon models. The deltas include hardware differences.",
                    theme::Tone::Warning,
                );
            }
            let wide = ui.available_width() >= 610.0;
            let row = egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(6, 3))
                .corner_radius(4);
            if wide {
                row.show(ui, |ui| {
                    ui.columns_const(|cells: &mut [egui::Ui; 4]| {
                        for (cell, heading) in
                            cells
                                .iter_mut()
                                .zip(["Sensor", "Baseline", "Tuned run", "Change"])
                        {
                            theme::muted(cell, heading);
                        }
                    })
                });
            }
            for (index, metric) in Metric::ALL.into_iter().enumerate() {
                let frame = if index % 2 == 0 {
                    row.fill(ui.visuals().faint_bg_color)
                } else {
                    row
                };
                frame.show(ui, |ui| {
                    let base = baseline.reading(metric);
                    let next = tuned.reading(metric);
                    let delta = next.change_from(base);
                    if wide {
                        ui.columns_const(|[sensor, before, after, change]| {
                            sensor.strong(metric.label());
                            show_reading(before, base, baseline.intervals, metric);
                            show_reading(after, next, tuned.intervals, metric);
                            show_change(change, delta, metric);
                        });
                    } else {
                        ui.strong(metric.label());
                        ui.horizontal_wrapped(|ui| {
                            theme::muted(ui, "Change");
                            show_change(ui, delta, metric);
                        });
                        ui.columns_const(|[before, after]| {
                            theme::muted(before, "Baseline");
                            show_reading(before, base, baseline.intervals, metric);
                            theme::muted(after, "Tuned run");
                            show_reading(after, next, tuned.intervals, metric);
                        });
                    }
                });
            }
            theme::muted(
                ui,
                "Change is tuned minus baseline. GPU load change uses percentage points (pp).",
            );
        });
    }
}

impl Slot {
    fn poll(&mut self) {
        if let Some(result) = jobs::poll(&mut self.pending) {
            match result {
                Ok(run) => self.run = Some(run),
                Err(error) => self.error = Some(error),
            }
        }
    }

    fn show(&mut self, ui: &mut egui::Ui, heading: &str, choose: &str, show_model: bool) {
        theme::card(ui, |ui| {
            theme::section(ui, heading);
            if ui
                .add_enabled(self.pending.is_none(), egui::Button::new(choose))
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("ZIP archive", &["zip"])
                    .pick_file()
            {
                self.file_name = path.file_name().map_or_else(
                    || "Selected ZIP".into(),
                    |name| name.to_string_lossy().into_owned(),
                );
                self.run = None;
                self.error = None;
                match jobs::start(ui.ctx(), "read-radeon-capture", move || {
                    Run::read_zip(&path)
                }) {
                    Ok(job) => self.pending = Some(job),
                    Err(error) => self.error = Some(error),
                }
                ui.ctx().request_repaint();
            }
            if !self.file_name.is_empty() {
                ui.add(egui::Label::new(&self.file_name).truncate())
                    .on_hover_text(&self.file_name);
            }
            if self.pending.is_some() {
                theme::muted(ui, "Reading ZIP…");
            }
            if let Some(error) = &self.error {
                ui.colored_label(
                    theme::palette(ui.ctx()).issue,
                    format!("Could not load capture. {error}"),
                );
            }
            if let Some(run) = &self.run {
                if show_model {
                    ui.strong(gpu_model(&run.model)).on_hover_text(&run.model);
                }
                let started = run.started_at;
                theme::muted(
                    ui,
                    format!(
                        "{} {:02}:{:02}:{:02} UTC",
                        started.date(),
                        started.hour(),
                        started.minute(),
                        started.second()
                    ),
                );
                theme::muted(
                    ui,
                    format!("{} · {} intervals", run.outcome.label(), run.intervals),
                );
                let load = run.load_range.map_or_else(
                    || "Unavailable".into(),
                    |(min, max)| format!("{min:.1}% to {max:.1}%"),
                );
                ui.strong(format!("GPU load range · {load}"));
            }
        });
    }
}

fn show_reading(ui: &mut egui::Ui, reading: Reading, total: usize, metric: Metric) {
    ui.spacing_mut().item_spacing.y = 2.0;
    if let Some(value) = reading.value {
        ui.label(format!("{value:.1}{}", metric.unit()));
    } else {
        theme::muted(ui, "Unavailable");
    }
    let missing = total.saturating_sub(reading.reported);
    if missing > 0 {
        let color = theme::palette(ui.ctx()).warning;
        ui.label(
            egui::RichText::new(format!("{missing} of {total} intervals missing"))
                .small()
                .color(color),
        );
    } else {
        theme::muted(ui, format!("{} intervals reported", reading.reported));
    }
}

fn show_change(ui: &mut egui::Ui, delta: Option<f64>, metric: Metric) {
    if let Some(delta) = delta {
        let value = if delta.abs() < 0.05 {
            "0.0".to_owned()
        } else {
            format!("{delta:+.1}")
        };
        ui.label(
            egui::RichText::new(format!("{value}{}", metric.change_unit()))
                .size(19.0)
                .strong()
                .color(theme::palette(ui.ctx()).accent),
        );
    } else {
        theme::muted(ui, "Unavailable");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_zero_can_have_partial_coverage_without_becoming_unavailable() {
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                show_reading(
                    ui,
                    Reading {
                        value: Some(0.0),
                        reported: 3,
                    },
                    5,
                    Metric::Fan,
                );
                show_change(ui, None, Metric::Fan);
            });
        });
        let labels: Vec<_> = output
            .shapes
            .into_iter()
            .filter_map(|shape| match shape.shape {
                egui::Shape::Text(text) => Some(text.galley.job.text.clone()),
                _ => None,
            })
            .collect();
        assert!(labels.iter().any(|label| label == "0.0 RPM"));
        assert!(
            labels
                .iter()
                .any(|label| label == "2 of 5 intervals missing")
        );
        assert!(labels.iter().any(|label| label == "Unavailable"));
    }
}
