use crate::{
    monitor_cards::{Card, CardMove, DragSurface, card_drop, drag_grip},
    telemetry::{CpuId, Frame},
    telemetry_labels::{cpu_label, gpu_model},
    telemetry_profiles::{Profile, Sensor},
    theme,
};
use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, RichText, Shape, Stroke, Ui};
use optimizer_windows::{
    amd_sensors::GpuSensors,
    game_frames::{FrameRates, Target},
};
use std::{cell::Cell, collections::VecDeque, time::Duration};
use time::OffsetDateTime;

const RETENTION: Duration = Duration::from_secs(120);
const CAPACITY: usize = 121;
const MAX_CONTIGUOUS: Duration = Duration::from_millis(2500);
const DISK_IDLE_OFFSET: f32 = 6.0;
const CORE_PLOT_HEIGHT: f32 = 54.0;

#[derive(Clone, Copy, Default, PartialEq)]
pub enum Range {
    HalfMinute,
    #[default]
    Minute,
    TwoMinutes,
}

impl Range {
    pub(crate) fn seconds(self) -> u64 {
        match self {
            Self::HalfMinute => 30,
            Self::Minute => 60,
            Self::TwoMinutes => 120,
        }
    }

    pub fn picker(range: &mut Self, ui: &mut Ui) {
        theme::muted(ui, "History");
        for (option, label) in [
            (Self::HalfMinute, "30 s"),
            (Self::Minute, "60 s"),
            (Self::TwoMinutes, "120 s"),
        ] {
            ui.selectable_value(range, option, label);
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Point {
    pub at: Duration,
    pub sampled_at: Duration,
    pub resumed: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    pub cpu: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) thread_usage: Vec<(CpuId, u16)>,
    pub ram: Option<f64>,
    #[serde(default)]
    pub ram_available: Option<f64>,
    pub gpu: Option<f64>,
    pub disk: Option<f64>,
    #[serde(default)]
    pub disk_transfers: Option<f64>,
    pub disk_idle: bool,
    pub receive: Option<f64>,
    pub send: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<(Target, FrameRates)>,
    pub gaming: Gaming,
    pub sensors: Vec<(i32, GpuSensors)>,
    pub attribution: Attribution,
}

impl Point {
    fn thread_busy(&self, thread: CpuId) -> Option<f64> {
        let index = self
            .thread_usage
            .binary_search_by_key(&thread, |&(id, _)| id)
            .ok()?;
        Some(f64::from(self.thread_usage[index].1) / 10.0)
    }
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Gaming {
    pub cpu_peak: Option<((u32, u32), f64)>,
    pub gpu_3d: Option<(String, String, f64)>,
    pub vram: Option<VideoMemory>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct VideoMemory {
    pub adapter: String,
    pub node: u32,
    pub used_gib: f64,
    pub total_gib: Option<f64>,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Attribution {
    pub disk: Option<(String, f64)>,
    pub gpu: Option<(String, String)>,
}

#[derive(Default)]
pub struct Layout<'a> {
    pub compact: bool,
    pub profile: Profile,
    pub cards: Option<&'a [Card]>,
    pub stacked: bool,
    pub reorder: Option<&'a Cell<Option<CardMove>>>,
    pub cpu_detail: &'a str,
    pub(crate) cpu_frame: Option<&'a Frame>,
    pub ram_detail: &'a str,
    pub sensor_adapter: Option<i32>,
    pub game_target: Option<Target>,
    pub baseline: Option<GpuSensors>,
}

#[derive(Clone, Copy, Default)]
struct ChartRow {
    disk: bool,
    network: bool,
    inline: bool,
}

pub struct Selection {
    metric: Metric,
    point: Point,
}

impl Selection {
    pub fn show(&self, ctx: &egui::Context) -> bool {
        let point = &self.point;
        let modal = egui::Modal::new(egui::Id::new("telemetry sample details")).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 64.0).min(535.0));
            theme::title(ui, "Sample details");
            let utc = point.observed_at.to_offset(time::UtcOffset::UTC);
            theme::muted(
                ui,
                format!(
                    "Observed {} {:02}:{:02}:{:02} UTC",
                    utc.date(),
                    utc.hour(),
                    utc.minute(),
                    utc.second()
                ),
            );
            ui.heading(self.metric.title());
            ui.strong(self.metric.reading(point));
            theme::muted(ui, self.metric.card().description());
            match self.metric {
                Metric::Disk => show_disk_sample(ui, point),
                Metric::Gpu | Metric::Graphics => {
                    let adapter = if self.metric == Metric::Gpu {
                        point
                            .attribution
                            .gpu
                            .as_ref()
                            .map(|(model, engine)| (model, engine))
                    } else {
                        point
                            .gaming
                            .gpu_3d
                            .as_ref()
                            .map(|(model, engine, _)| (model, engine))
                    };
                    if let Some((model, engine)) = adapter {
                        ui.label(gpu_model(model));
                        ui.collapsing("Windows counter details", |ui| {
                            ui.label(model);
                            ui.label(engine);
                        });
                    }
                }
                Metric::BusyCpu => {
                    if let Some((id @ (group, processor), _)) = point.gaming.cpu_peak {
                        ui.label(cpu_label(id));
                        ui.collapsing("Windows counter details", |ui| {
                            ui.label(format!("Group {group} · Logical processor {processor}"));
                        });
                    }
                }
                Metric::Vram => {
                    if let Some(memory) = &point.gaming.vram {
                        ui.label(memory.detail());
                        ui.collapsing("Windows counter details", |ui| {
                            ui.label(&memory.adapter);
                            ui.label(format!("Node {}", memory.node));
                        });
                    }
                }
                Metric::Sensor(selected, Some(id))
                    if point.sensors.iter().any(|(adapter, _)| *adapter == id) =>
                {
                    for sensor in [
                        Sensor::Load,
                        Sensor::CoreClock,
                        Sensor::Voltage,
                        Sensor::BoardPower,
                        Sensor::Edge,
                        Sensor::Hotspot,
                        Sensor::MemoryClock,
                        Sensor::Fan,
                    ]
                    .into_iter()
                    .filter(|&sensor| sensor != selected)
                    {
                        let metric = Metric::Sensor(sensor, Some(id));
                        ui.label(format!("{} · {}", sensor.title(), metric.reading(point)));
                    }
                }
                _ => {}
            }
            if !matches!(self.metric, Metric::Sensor(_, _)) {
                ui.collapsing("Other readings at this time", |ui| {
                    if self.metric != Metric::Disk {
                        ui.strong("Disk latency");
                        show_disk_sample(ui, point);
                    }
                    if self.metric != Metric::Gpu {
                        ui.strong("GPU activity");
                        if let Some((adapter, engine)) = &point.attribution.gpu
                            && let Some(utilization) = point.gpu
                        {
                            ui.label(format!("{} · {utilization:.1}%", gpu_model(adapter)))
                                .on_hover_text(engine);
                        } else {
                            theme::muted(ui, "Unavailable");
                        }
                    }
                    if matches!(
                        self.metric,
                        Metric::BusyCpu | Metric::Graphics | Metric::Vram
                    ) {
                        if self.metric != Metric::BusyCpu
                            && let Some((id, percent)) = point.gaming.cpu_peak
                        {
                            ui.label(format!("{} · {percent:.1}%", cpu_label(id)));
                        }
                        if self.metric != Metric::Graphics
                            && let Some((model, engine, percent)) = &point.gaming.gpu_3d
                        {
                            ui.label(format!(
                                "GPU 3D load · {} · {percent:.1}%",
                                gpu_model(model)
                            ))
                            .on_hover_text(engine);
                        }
                        if self.metric != Metric::Vram
                            && let Some(memory) = &point.gaming.vram
                        {
                            ui.label(format!(
                                "GPU memory · {:.1} GiB used · {}",
                                memory.used_gib,
                                memory.detail()
                            ));
                        }
                    }
                });
            }
            ui.button("Close sample details").clicked()
        });
        modal.inner || modal.should_close()
    }
}

fn show_disk_sample(ui: &mut Ui, point: &Point) {
    if let Some((disk, transfers)) = &point.attribution.disk
        && let Some(latency) = point.disk
    {
        ui.label(format!(
            "{disk} · {latency:.3} ms · {transfers:.1} transfers/s"
        ));
    } else {
        theme::muted(
            ui,
            if point.disk_idle {
                "No transfers"
            } else {
                "Unavailable"
            },
        );
    }
}

#[derive(Default)]
pub struct History(VecDeque<Point>);

impl History {
    pub fn latest_sample(&self) -> Option<Duration> {
        self.0.back().map(|point| point.sampled_at)
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.0.clear();
    }

    pub fn push(&mut self, point: Point) {
        while self.0.front().is_some_and(|first| {
            self.0.len() >= CAPACITY || point.at.saturating_sub(first.at) > RETENTION
        }) {
            self.0.pop_front();
        }
        self.0.push_back(point);
    }

    pub(crate) fn show_core_plot(
        &self,
        ui: &mut Ui,
        range: Range,
        threads: &[CpuId],
        colors: &[Color32],
    ) {
        let (rect, response) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(1.0), CORE_PLOT_HEIGHT),
            egui::Sense::hover(),
        );
        if !ui.is_rect_visible(rect) {
            return;
        }
        let palette = theme::palette(ui.ctx());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 3, palette.canvas);
        let plot = rect.shrink2(egui::vec2((rect.width() / 4.0).min(2.0), 2.0));
        painter.hline(
            plot.x_range(),
            plot.center().y,
            Stroke::new(1.0_f32, palette.border),
        );
        let Some(latest) = self.0.back() else {
            return;
        };
        let range_seconds = range.seconds() as f64;
        let points = self
            .0
            .iter()
            .filter(|point| latest.at.saturating_sub(point.at).as_secs_f64() <= range_seconds);
        let x_at = |at| {
            let age = latest.at.saturating_sub(at).as_secs_f64();
            egui::lerp(plot.x_range(), (1.0 - age / range_seconds) as f32)
        };
        for (index, (&thread, &color)) in threads.iter().zip(colors.iter().cycle()).enumerate() {
            draw_thread_trace(
                &painter,
                points.clone(),
                |point| {
                    point.thread_busy(thread).map(|busy| {
                        let y = egui::lerp(plot.bottom()..=plot.top(), (busy / 100.0) as f32);
                        Pos2::new(x_at(point.at), y)
                    })
                },
                color,
                index % 2 == 1,
            );
        }
        if let Some(pointer) = response.hover_pos()
            && let Some(point) = nearest_point(points, pointer.x, 5.0, x_at)
        {
            let age = latest
                .sampled_at
                .saturating_sub(point.sampled_at)
                .as_secs_f64();
            response.on_hover_ui(|ui| {
                theme::muted(ui, format!("{age:.0} s before latest sample"));
                for (&id, &color) in threads.iter().zip(colors.iter().cycle()) {
                    let readout = point
                        .thread_busy(id)
                        .map_or_else(|| "Unavailable".into(), |busy| format!("{busy:.1}%"));
                    ui.horizontal(|ui| {
                        ui.colored_label(color, cpu_label(id));
                        ui.label(readout);
                    });
                }
            });
        }
    }

    #[cfg(test)]
    fn append(&mut self, other: &mut Self) {
        for point in other.0.drain(..) {
            self.push(point);
        }
    }

    pub fn show(&self, ui: &mut Ui, range: Range, layout: Layout<'_>) -> Option<Selection> {
        if !layout.compact
            && layout.profile == Profile::Undervolt
            && layout.sensor_adapter.is_none()
        {
            return None;
        }
        let columns = match (layout.compact, layout.stacked) {
            (true, true) => 1,
            (true, false) => 2,
            (false, _) => {
                let spacing = ui.spacing().item_spacing.x;
                (((ui.available_width() + spacing) / (248.0 + spacing)).floor() as usize)
                    .clamp(1, 3)
            }
        };
        let mut cards = layout
            .cards
            .unwrap_or_else(|| Card::for_profile(layout.profile));
        let mut selected = None;
        while let Some(&first) = cards.first() {
            let count = if first == Card::CpuCores {
                1
            } else {
                cards
                    .iter()
                    .take(columns)
                    .position(|&card| card == Card::CpuCores)
                    .unwrap_or(cards.len().min(columns))
            };
            let (row, remaining) = cards.split_at(count);
            let row_columns =
                if first == Card::CpuCores || remaining.first() == Some(&Card::CpuCores) {
                    count
                } else {
                    columns
                };
            selected = self.row(ui, range, row, row_columns, &layout).or(selected);
            cards = remaining;
        }
        selected
    }

    fn row(
        &self,
        ui: &mut Ui,
        range: Range,
        cards: &[Card],
        columns: usize,
        layout: &Layout<'_>,
    ) -> Option<Selection> {
        let row = ChartRow {
            disk: cards.contains(&Card::Disk),
            network: cards.contains(&Card::Network),
            inline: layout.compact && layout.stacked,
        };
        let show = |ui: &mut Ui, card: Card| {
            let draw = |ui: &mut Ui| {
                if let Some(metric) =
                    Metric::for_card(card, layout.sensor_adapter, layout.game_target)
                {
                    self.card(ui, range, metric, layout, row)
                } else {
                    theme::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            if layout.reorder.is_some() {
                                drag_grip(ui, card, DragSurface::Monitor);
                            }
                            ui.strong(card.title()).on_hover_text(card.description());
                        });
                        if let Some(frame) = layout.cpu_frame {
                            frame.show_cpu_cores(ui, self, range);
                        } else {
                            theme::muted(ui, "Waiting for CPU readings…");
                        }
                    });
                    None
                }
            };
            if let Some(reorder) = layout.reorder {
                let rendered = ui.push_id(card, draw);
                if let Some(change) = card_drop(
                    ui,
                    rendered.response.rect,
                    card,
                    DragSurface::Monitor,
                    columns > 1,
                ) {
                    reorder.set(Some(change));
                }
                rendered.inner
            } else {
                draw(ui)
            }
        };
        if columns == 1 {
            show(ui, cards[0])
        } else {
            ui.columns(columns, |columns| {
                columns
                    .iter_mut()
                    .zip(cards)
                    .fold(None, |selected, (ui, &metric)| {
                        show(ui, metric).or(selected)
                    })
            })
        }
    }

    fn card(
        &self,
        ui: &mut Ui,
        range: Range,
        metric: Metric,
        layout: &Layout<'_>,
        row: ChartRow,
    ) -> Option<Selection> {
        let latest = self.0.back()?;
        let range_seconds = range.seconds() as f64;
        let window = self
            .0
            .iter()
            .filter(|point| latest.at.saturating_sub(point.at).as_secs_f64() <= range_seconds);
        let palette = theme::palette(ui.ctx());
        let (first, second) = metric.colors(theme::active_base(ui.ctx()));
        let (minimum, peak) =
            if metric.percent() && !layout.compact && layout.profile != Profile::Gaming {
                (None, None)
            } else {
                window
                    .clone()
                    .flat_map(|point| [metric.value(point), metric.second(point)])
                    .flatten()
                    .fold((None, None), |(low, high), value| {
                        (
                            Some(low.map_or(value, |other: f64| other.min(value))),
                            Some(high.map_or(value, |other: f64| other.max(value))),
                        )
                    })
            };
        let (minimum, maximum) = metric.axis_bounds(minimum, peak);

        let show_summary = |ui: &mut Ui| {
            ui.horizontal(|ui| {
                if layout.reorder.is_some() {
                    drag_grip(ui, metric.card(), DragSurface::Monitor);
                }
                let title =
                    ui.add(egui::Label::new(RichText::new(metric.title()).strong()).truncate());
                title.on_hover_ui(|ui| {
                    ui.label(metric.card().description());
                    if row.inline
                        && metric != Metric::Network
                        && let Some(peak) = peak
                    {
                        ui.label(format!("Peak {}", metric.format(Some(peak))));
                    }
                    if row.inline && row.disk {
                        ui.label(
                            "The lower strip shows idle time. Blank intervals have no reading.",
                        );
                    }
                });
            });
            show_reading(ui, metric, latest, (first, second), layout.compact, row);
            show_captions(ui, metric, latest, peak, layout, row.inline);
        };
        let show_plot = |ui: &mut Ui| {
            let disk = metric == Metric::Disk;
            let height = match (row.inline, layout.compact, disk) {
                (true, _, true) => 66.0,
                (true, _, false) => 56.0,
                (false, true, _) => 82.0,
                (false, false, _) => 104.0,
            };
            let (rect, response) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), height),
                egui::Sense::click(),
            );
            response.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,
                    true,
                    format!("Inspect {} sample", metric.title()),
                )
            });
            if row.disk && !row.inline {
                caption(
                    ui,
                    if disk {
                        "Idle strip · blank = no data".into()
                    } else {
                        String::new()
                    },
                    palette.muted,
                    false,
                );
            }
            if !ui.is_rect_visible(rect) {
                return None;
            }
            let plot = Rect::from_min_max(
                rect.min + egui::vec2(if disk { 14.0 } else { 3.0 }, 12.0),
                rect.max
                    - egui::vec2(
                        3.0,
                        match (row.inline, row.disk) {
                            (true, false) => 13.0,
                            (true, true) => 25.0,
                            (false, false) => 24.0,
                            (false, true) => 35.0,
                        },
                    ),
            );
            let idle_y = plot.bottom() + DISK_IDLE_OFFSET;
            let mut sample_area = plot;
            if disk {
                sample_area.max.y = idle_y + 4.0;
            }
            let painter = ui.painter_at(rect);
            for fraction in [0.0, 0.5, 1.0] {
                let y = egui::lerp(plot.bottom()..=plot.top(), fraction);
                painter.hline(plot.x_range(), y, Stroke::new(1.0_f32, palette.border));
            }
            let edge_label = |pos, align, label| {
                painter.text(pos, align, label, FontId::monospace(10.0), palette.muted);
            };
            edge_label(plot.left_top(), Align2::LEFT_BOTTOM, metric.axis(maximum));
            let has_gap = window.clone().any(|point| point.resumed);
            if row.inline {
                if disk {
                    let left = rect.left() + 1.0;
                    let y = rect.bottom() - 5.0;
                    painter.hline(left..=left + 8.0, y, Stroke::new(2.0_f32, palette.accent));
                    edge_label(
                        Pos2::new(left + 12.0, rect.bottom()),
                        Align2::LEFT_BOTTOM,
                        "Idle".into(),
                    );
                }
                if has_gap {
                    edge_label(
                        rect.center_bottom(),
                        Align2::CENTER_BOTTOM,
                        "Pause gap".into(),
                    );
                }
            } else {
                edge_label(
                    rect.left_bottom(),
                    Align2::LEFT_BOTTOM,
                    if has_gap && layout.compact && rect.width() < 170.0 {
                        "Pause gap".into()
                    } else if has_gap {
                        format!("−{} s · pause gap", range.seconds())
                    } else {
                        format!("−{} s", range.seconds())
                    },
                );
            }
            edge_label(rect.right_bottom(), Align2::RIGHT_BOTTOM, "Now".into());
            if disk {
                let pos = plot.left_bottom() - egui::vec2(3.0, 0.0);
                edge_label(pos, Align2::RIGHT_CENTER, "0".into());
            } else {
                let floor = if matches!(metric, Metric::Sensor(_, _)) {
                    metric.axis(minimum)
                } else {
                    "0".into()
                };
                edge_label(plot.left_bottom(), Align2::LEFT_TOP, floor);
            }

            let x_at = |at| {
                let age = latest.at.saturating_sub(at).as_secs_f64();
                egui::lerp(
                    plot.left()..=plot.right(),
                    (1.0 - age / range_seconds) as f32,
                )
            };
            let draw = |read: fn(Metric, &Point) -> Option<f64>, color| {
                let mut line = Vec::new();
                let mut previous = None;
                let mut last_source = None;
                let flush = |line: &mut Vec<Pos2>| match line.len() {
                    0 => {}
                    1 => {
                        painter.circle_filled(line[0], 2.0, color);
                        line.clear();
                    }
                    _ => {
                        painter.add(Shape::line(
                            std::mem::take(line),
                            Stroke::new(1.8_f32, color),
                        ));
                    }
                };
                for point in window.clone() {
                    let value = read(metric, point);
                    let source = metric.game_rates(point).map(|sample| sample.source);
                    if source != last_source || point.resumed || !joins(previous, point.at, value) {
                        flush(&mut line);
                    }
                    if let Some(value) = value {
                        let height =
                            ((value - minimum) / (maximum - minimum)).clamp(0.0, 1.0) as f32;
                        line.push(Pos2::new(
                            x_at(point.at),
                            egui::lerp(plot.bottom()..=plot.top(), height),
                        ));
                        previous = Some(point.at);
                    } else {
                        previous = None;
                    }
                    last_source = source;
                }
                flush(&mut line);
            };
            let pixels_per_second = plot.width() / range_seconds as f32;
            if disk {
                draw_disk_samples(
                    &painter,
                    plot,
                    window.clone(),
                    x_at,
                    pixels_per_second,
                    maximum,
                    (first, palette.accent),
                );
            } else {
                draw(Metric::value, first);
                if metric == Metric::Network || metric.card() == Card::GameFrameTime {
                    draw(Metric::second, second);
                }
            }
            let point_at = |pointer: Pos2| {
                if !sample_area.contains(pointer) {
                    return None;
                }
                nearest_point(window.clone(), pointer.x, pixels_per_second, x_at)
            };
            let selected = if response.clicked() {
                response
                    .interact_pointer_pos()
                    .map_or(Some(latest), point_at)
            } else {
                None
            };
            if let Some(point) = response.hover_pos().and_then(point_at) {
                painter.vline(
                    x_at(point.at),
                    sample_area.y_range(),
                    Stroke::new(1.0_f32, palette.muted),
                );
                let age = latest
                    .sampled_at
                    .saturating_sub(point.sampled_at)
                    .as_secs_f64();
                response
                    .on_hover_text(metric.sample_label(point, age))
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
            }
            selected.map(|point| Selection {
                metric,
                point: point.clone(),
            })
        };
        let margin = if row.inline {
            7
        } else if layout.compact {
            10
        } else {
            15
        };
        theme::card_with_margin(ui, margin, |ui| {
            if layout.compact {
                ui.spacing_mut().item_spacing.y = 3.0;
            }
            if row.inline {
                ui.columns_const(|[summary, plot]| {
                    show_summary(summary);
                    show_plot(plot)
                })
            } else {
                show_summary(ui);
                show_plot(ui)
            }
        })
    }
}

fn draw_thread_trace<'a>(
    painter: &egui::Painter,
    points: impl Iterator<Item = &'a Point>,
    position: impl Fn(&Point) -> Option<Pos2>,
    color: Color32,
    dashed: bool,
) {
    let mut line = Vec::new();
    let flush = |line: &mut Vec<Pos2>| {
        let stroke = Stroke::new(1.3_f32, color);
        match line.len() {
            0 => {}
            1 => {
                painter.circle_filled(line[0], if dashed { 1.1 } else { 1.6 }, color);
                line.clear();
            }
            _ if dashed => {
                painter.extend(Shape::dashed_line(line, stroke, 4.0, 3.0));
                line.clear();
            }
            _ => {
                painter.add(Shape::line(std::mem::take(line), stroke));
            }
        }
    };
    let mut previous = None;
    for point in points {
        let value = position(point);
        if point.resumed
            || value.is_none()
            || previous.is_some_and(|at| point.at.saturating_sub(at) > MAX_CONTIGUOUS)
        {
            flush(&mut line);
        }
        previous = value.map(|position| {
            line.push(position);
            point.at
        });
    }
    flush(&mut line);
}

fn show_reading(
    ui: &mut Ui,
    metric: Metric,
    point: &Point,
    (first, second): (Color32, Color32),
    compact: bool,
    row: ChartRow,
) {
    let palette = theme::palette(ui.ctx());
    let size = match (compact, ui.available_width() < 165.0) {
        (true, true) => 18.0,
        (true, false) => 24.0,
        (false, _) => 29.0,
    };
    let rate_size = if row.inline {
        14.0
    } else if compact {
        15.0
    } else {
        18.0
    };
    // Two full-width rate lines give each direction enough room in a narrow card.
    let network_rows = row.inline || (compact && ui.available_width() < 212.0);
    let line_height = ui.fonts(|fonts| fonts.row_height(&FontId::proportional(size)));
    let height = if row.network {
        let rate_height = ui.fonts(|fonts| fonts.row_height(&FontId::proportional(rate_size)));
        let label_height = if network_rows {
            rate_height
        } else {
            ui.text_style_height(&egui::TextStyle::Small)
        };
        (label_height + rate_height + 2.0).max(line_height)
    } else {
        line_height
    };
    chart_slot(ui, height.ceil() + 1.0, |ui| {
        if metric == Metric::Network {
            ui.spacing_mut().item_spacing.y = 2.0;
            let show = |ui: &mut Ui, label: &str, rate: Option<f64>, color| {
                let value = network_reading(rate);
                let text = if network_rows {
                    format!("{label} {value}")
                } else {
                    ui.small(label);
                    value
                };
                fit_reading(
                    ui,
                    text,
                    rate_size,
                    if rate.is_some() { color } else { palette.muted },
                )
                .on_hover_text(metric.format(rate));
            };
            if network_rows {
                show(ui, "Receive", point.receive, first);
                show(ui, "Send", point.send, second);
            } else {
                ui.columns_const(|[receive, send]| {
                    show(receive, "Receive", point.receive, first);
                    show(send, "Send", point.send, second);
                });
            }
        } else {
            let measured =
                metric.value(point).is_some() && !(metric == Metric::Disk && point.disk_idle);
            let value = metric.reading(point);
            fit_reading(
                ui,
                value,
                size,
                if measured { first } else { palette.muted },
            );
        }
    });
}

fn fit_reading(ui: &mut Ui, value: String, mut size: f32, color: Color32) -> egui::Response {
    // Use egui's actual glyph widths so font rasterization and display scale are
    // accounted for. Reuse the unwrapped layout when painting the label.
    let width = (ui.available_width() - 1.0).max(1.0);
    let galley = ui.fonts(|fonts| {
        let mut galley = fonts.layout_no_wrap(value, FontId::proportional(size), color);
        while galley.size().x > width && size > 1.0 {
            size = (size * width / galley.size().x).min(size - 0.5).max(1.0);
            galley =
                fonts.layout_no_wrap(galley.text().to_owned(), FontId::proportional(size), color);
        }
        galley
    });
    ui.label(galley)
}

fn show_captions(
    ui: &mut Ui,
    metric: Metric,
    point: &Point,
    peak: Option<f64>,
    layout: &Layout<'_>,
    inline: bool,
) {
    let color = theme::palette(ui.ctx()).muted;
    if let Metric::Sensor(sensor, _) = metric {
        let comparison = layout.baseline.and_then(|baseline| {
            let delta = metric.value(point)? - sensor.value(baseline)?;
            Some(format!(
                "{:+.*}{} vs baseline",
                sensor.precision(),
                delta,
                metric.unit()
            ))
        });
        if layout.compact || layout.baseline.is_some() {
            caption(ui, comparison.unwrap_or_default(), color, true);
        }
    } else if layout.profile != Profile::Undervolt {
        caption(ui, metric.detail(point, layout), color, false);
    }
    if (layout.compact || layout.profile == Profile::Gaming) && !inline {
        let peak = peak.filter(|_| metric != Metric::Network);
        caption(
            ui,
            peak.map_or_else(String::new, |value| {
                format!("Peak {}", metric.format(Some(value)))
            }),
            color,
            true,
        );
    }
}

fn caption(ui: &mut Ui, text: String, color: Color32, numeric: bool) {
    let height = ui.text_style_height(&egui::TextStyle::Small).ceil() + 1.0;
    if text.is_empty() {
        ui.allocate_space(egui::vec2(ui.available_width(), height));
    } else {
        chart_slot(ui, height, |ui| {
            if numeric {
                let size = egui::TextStyle::Small.resolve(ui.style()).size;
                fit_reading(ui, text, size, color);
            } else {
                ui.add(egui::Label::new(RichText::new(&text).color(color).small()).truncate())
                    .on_hover_text(text);
            }
        });
    }
}

fn chart_slot(ui: &mut Ui, height: f32, contents: impl FnOnce(&mut Ui)) {
    // Reserve the same space whether or not egui paints a label in this slot.
    let (_, rect) = ui.allocate_space(egui::vec2(ui.available_width(), height));
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    child.set_clip_rect(child.clip_rect().intersect(rect));
    contents(&mut child);
}

fn network_reading(rate: Option<f64>) -> String {
    match rate {
        Some(rate) if rate >= 1_048_576.0 => format!("{:.1} GiB/s", rate / 1_048_576.0),
        Some(rate) if rate >= 1024.0 => format!("{:.1} MiB/s", rate / 1024.0),
        rate => Metric::Network.format(rate),
    }
}

fn draw_disk_samples<'a>(
    painter: &egui::Painter,
    plot: Rect,
    points: impl Iterator<Item = &'a Point>,
    x_at: impl Fn(Duration) -> f32,
    pixels_per_second: f32,
    maximum: f64,
    (latency_color, idle_color): (Color32, Color32),
) {
    let idle_y = plot.bottom() + DISK_IDLE_OFFSET;
    let idle_band = |(left, last): (f32, Duration)| {
        painter.rect_filled(
            Rect::from_min_max(
                Pos2::new(left, idle_y - 1.5),
                Pos2::new(x_at(last), idle_y + 1.5),
            ),
            1,
            idle_color,
        );
    };
    let bar_width = (pixels_per_second * 0.72).clamp(0.75, 10.0);
    let mut idle = None;
    for point in points {
        let x = x_at(point.at);
        if point.disk_idle {
            if let Some((left, last)) = idle
                && !point.resumed
                && point.at.saturating_sub(last) <= MAX_CONTIGUOUS
            {
                idle = Some((left, point.at));
                continue;
            }
            if let Some(prior) = idle.replace(((x - pixels_per_second).max(plot.left()), point.at))
            {
                idle_band(prior);
            }
            continue;
        }
        if let Some(prior) = idle.take() {
            idle_band(prior);
        }
        if let Some(latency) = point.disk {
            let fraction = (latency / maximum).clamp(0.0, 1.0) as f32;
            let height = (plot.height() * fraction).max(1.5);
            let left = (x - bar_width / 2.0).clamp(plot.left(), plot.right() - bar_width);
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(left, plot.bottom() - height),
                    egui::vec2(bar_width, height),
                ),
                1,
                latency_color,
            );
        }
    }
    if let Some(prior) = idle {
        idle_band(prior);
    }
}

fn nearest_point<'a>(
    points: impl Iterator<Item = &'a Point>,
    x: f32,
    tolerance: f32,
    position: impl Fn(Duration) -> f32,
) -> Option<&'a Point> {
    let distance = |point: &Point| (position(point.at) - x).abs();
    points
        .min_by(|a, b| distance(a).total_cmp(&distance(b)))
        .filter(|point| distance(point) <= tolerance)
}

fn joins(previous: Option<Duration>, at: Duration, value: Option<f64>) -> bool {
    value.is_some()
        && previous.is_some_and(|previous| at.saturating_sub(previous) <= MAX_CONTIGUOUS)
}

#[derive(Clone, Copy, PartialEq)]
enum Metric {
    Cpu,
    BusyCpu,
    Ram,
    Gpu,
    Graphics,
    Vram,
    Disk,
    Network,
    RamAvailable,
    DiskTransfers,
    NetworkReceive,
    NetworkSend,
    Game(Card, Option<Target>),
    Sensor(Sensor, Option<i32>),
}

impl Metric {
    fn for_card(
        card: Card,
        sensor_adapter: Option<i32>,
        game_target: Option<Target>,
    ) -> Option<Self> {
        Some(match card {
            Card::CpuCores => return None,
            Card::Cpu => Self::Cpu,
            Card::BusyCpu => Self::BusyCpu,
            Card::Ram => Self::Ram,
            Card::RamAvailable => Self::RamAvailable,
            Card::Gpu => Self::Gpu,
            Card::Graphics => Self::Graphics,
            Card::Vram => Self::Vram,
            Card::Disk => Self::Disk,
            Card::DiskTransfers => Self::DiskTransfers,
            Card::Network => Self::Network,
            Card::NetworkReceive => Self::NetworkReceive,
            Card::NetworkSend => Self::NetworkSend,
            Card::GameFps | Card::GameFrameTime | Card::GameLow => Self::Game(card, game_target),
            Card::Sensor(sensor) => Self::Sensor(sensor, sensor_adapter),
        })
    }

    fn card(self) -> Card {
        match self {
            Self::Cpu => Card::Cpu,
            Self::BusyCpu => Card::BusyCpu,
            Self::Ram => Card::Ram,
            Self::Gpu => Card::Gpu,
            Self::Graphics => Card::Graphics,
            Self::Vram => Card::Vram,
            Self::Disk => Card::Disk,
            Self::Network => Card::Network,
            Self::NetworkReceive => Card::NetworkReceive,
            Self::NetworkSend => Card::NetworkSend,
            Self::RamAvailable => Card::RamAvailable,
            Self::DiskTransfers => Card::DiskTransfers,
            Self::Game(card, _) => card,
            Self::Sensor(sensor, _) => Card::Sensor(sensor),
        }
    }

    fn title(self) -> &'static str {
        self.card().title()
    }

    fn colors(self, base: theme::Base) -> (Color32, Color32) {
        let chart = theme::chart_colors(base);
        let color = match self {
            Self::Cpu | Self::BusyCpu | Self::Sensor(Sensor::CoreClock, _) => chart.cpu,
            Self::Ram | Self::RamAvailable | Self::Vram | Self::Sensor(Sensor::MemoryClock, _) => {
                chart.memory
            }
            Self::Gpu | Self::Graphics | Self::Sensor(Sensor::Load, _) => chart.gpu,
            Self::Disk | Self::DiskTransfers | Self::Sensor(Sensor::Edge | Sensor::Hotspot, _) => {
                chart.disk
            }
            Self::Network | Self::NetworkReceive | Self::Sensor(Sensor::Fan, _) => chart.network,
            Self::NetworkSend => chart.power,
            Self::Game(Card::GameFrameTime, _) => chart.disk,
            Self::Game(Card::GameLow, _) => chart.memory,
            Self::Game(_, _) => chart.gpu,
            Self::Sensor(Sensor::Voltage | Sensor::BoardPower, _) => chart.power,
        };
        (color, chart.power)
    }

    fn value(self, point: &Point) -> Option<f64> {
        match self {
            Self::Cpu => point.cpu,
            Self::BusyCpu => point.gaming.cpu_peak.map(|(_, value)| value),
            Self::Ram => point.ram,
            Self::RamAvailable => point.ram_available,
            Self::Gpu => point.gpu,
            Self::Graphics => point.gaming.gpu_3d.as_ref().map(|(_, _, value)| *value),
            Self::Vram => point.gaming.vram.as_ref().map(|memory| memory.used_gib),
            Self::Disk => point.disk,
            Self::DiskTransfers => point.disk_transfers,
            Self::Network | Self::NetworkReceive => point.receive,
            Self::NetworkSend => point.send,
            Self::Game(card, _) => {
                let rates = self.game_rates(point)?;
                match card {
                    Card::GameFps => Some(rates.fps),
                    Card::GameFrameTime => Some(rates.mean_ms),
                    Card::GameLow => rates.low_fps,
                    _ => None,
                }
            }
            Self::Sensor(sensor, id) => {
                let id = id?;
                let (_, readings) = point.sensors.iter().find(|(adapter, _)| *adapter == id)?;
                sensor.value(*readings)
            }
        }
    }

    fn second(self, point: &Point) -> Option<f64> {
        match self {
            Self::Network => point.send,
            Self::Game(Card::GameFrameTime, _) => {
                self.game_rates(point).map(|sample| sample.worst_ms)
            }
            _ => None,
        }
    }

    fn game_rates(self, point: &Point) -> Option<FrameRates> {
        if let Self::Game(_, Some(target)) = self
            && let Some((observed, rates)) = point.game
            && target == observed
        {
            Some(rates)
        } else {
            None
        }
    }

    fn percent(self) -> bool {
        matches!(
            self,
            Self::Cpu
                | Self::BusyCpu
                | Self::Ram
                | Self::Gpu
                | Self::Graphics
                | Self::Sensor(Sensor::Load, _)
        )
    }

    fn unit(self) -> &'static str {
        self.card().unit()
    }

    fn detail(self, point: &Point, layout: &Layout<'_>) -> String {
        match self {
            Self::Cpu => layout.cpu_detail.into(),
            Self::BusyCpu => point
                .gaming
                .cpu_peak
                .map_or_else(String::new, |(id, _)| cpu_label(id)),
            Self::Ram => layout.ram_detail.into(),
            Self::Gpu => point
                .attribution
                .gpu
                .as_ref()
                .map_or_else(String::new, |(adapter, _)| gpu_model(adapter).into_owned()),
            Self::Graphics => point
                .gaming
                .gpu_3d
                .as_ref()
                .map_or_else(String::new, |(adapter, _, _)| {
                    gpu_model(adapter).into_owned()
                }),
            Self::Vram => point
                .gaming
                .vram
                .as_ref()
                .map_or_else(String::new, VideoMemory::detail),
            Self::Disk if point.disk_idle => "Across reporting drives".into(),
            Self::Disk => point
                .attribution
                .disk
                .as_ref()
                .map_or_else(String::new, |(disk, _)| disk.clone()),
            Self::Network | Self::NetworkReceive | Self::NetworkSend => {
                "Connected interfaces".into()
            }
            Self::DiskTransfers => "Physical drives".into(),
            Self::RamAvailable => "Physical memory".into(),
            Self::Game(Card::GameFrameTime, _) => {
                self.game_rates(point).map_or_else(String::new, |rates| {
                    format!("Worst {:.1} ms", rates.worst_ms)
                })
            }
            Self::Game(Card::GameLow, _) => "Rolling 30 s · needs 100 intervals".into(),
            Self::Game(_, _) => "Application presents".into(),
            Self::Sensor(_, _) => String::new(),
        }
    }

    fn format(self, value: Option<f64>) -> String {
        let decimals = if let Self::Sensor(sensor, _) = self {
            sensor.precision()
        } else {
            1
        };
        value.map_or_else(
            || "Unavailable".into(),
            |value| format!("{value:.decimals$}{}", self.unit()),
        )
    }

    fn axis_bounds(self, minimum: Option<f64>, peak: Option<f64>) -> (f64, f64) {
        if self.percent() {
            return (0.0, 100.0);
        }
        if let Self::Sensor(sensor, _) = self {
            let step = sensor.axis_step();
            let first = minimum.unwrap_or_default();
            let last = peak.unwrap_or_default();
            let low = ((first - step * 0.15) / step).floor() * step;
            let low = if matches!(sensor, Sensor::Edge | Sensor::Hotspot) && first < 0.0 {
                low
            } else {
                low.max(0.0)
            };
            let high = ((last + step * 0.15) / step).ceil() * step;
            return (low, high.max(low + step));
        }
        (0.0, peak.unwrap_or_default().ceil().max(1.0))
    }

    fn axis(self, maximum: f64) -> String {
        format!("{maximum:.0}{}", self.unit())
    }

    fn reading(self, point: &Point) -> String {
        match self {
            Self::Disk if point.disk_idle => "No transfers".into(),
            Self::NetworkReceive | Self::NetworkSend => network_reading(self.value(point)),
            Self::Network => format!(
                "Receive {} · Send {}",
                self.format(point.receive),
                self.format(point.send)
            ),
            _ => self.format(self.value(point)),
        }
    }

    fn sample_label(self, point: &Point, age: f64) -> String {
        if let Self::Game(Card::GameFrameTime, _) = self
            && let Some(rates) = self.game_rates(point)
        {
            format!(
                "{age:.1} s ago · mean {:.1} ms · worst {:.1} ms",
                rates.mean_ms, rates.worst_ms
            )
        } else {
            format!("{age:.1} s ago · {}", self.reading(point))
        }
    }
}

impl VideoMemory {
    fn detail(&self) -> String {
        let model = gpu_model(&self.adapter);
        self.total_gib.map_or_else(
            || model.to_string(),
            |total| format!("of {total:.1} GiB · {model}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(at: Duration) -> Point {
        Point {
            at,
            sampled_at: at,
            resumed: false,
            observed_at: OffsetDateTime::UNIX_EPOCH,
            cpu: Some(0.0),
            thread_usage: Vec::new(),
            ram: None,
            ram_available: None,
            gpu: None,
            disk: None,
            disk_transfers: Some(0.0),
            disk_idle: true,
            receive: Some(0.0),
            send: None,
            game: None,
            gaming: Gaming::default(),
            sensors: Vec::new(),
            attribution: Attribution::default(),
        }
    }

    #[test]
    fn core_history_keeps_sibling_spikes_separate_and_breaks_only_the_missing_trace() {
        let threads = [(0, 0), (0, 4)];
        let colors = [
            Color32::from_rgb(110, 225, 211),
            Color32::from_rgb(255, 205, 136),
        ];
        let mut history = History::default();
        for (seconds, first, second, resumed) in [
            (0, Some(0), 100, false),
            (1, Some(1000), 100, false),
            (2, None, 1000, false),
            (3, Some(500), 1000, false),
            (4, Some(700), 500, true),
            (5, Some(750), 550, false),
            (9, Some(0), 300, false),
        ] {
            let mut sample = point(Duration::from_secs(seconds));
            sample.thread_usage = threads
                .into_iter()
                .zip([first, Some(second)])
                .filter_map(|(id, value)| value.map(|value| (id, value)))
                .collect();
            sample.resumed = resumed;
            history.push(sample);
        }
        let ctx = egui::Context::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(360.0, 300.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    history.show_core_plot(ui, Range::HalfMinute, &threads, &colors);
                });
            },
        );
        let mut paths = Vec::new();
        let mut dots = 0;
        let mut dashed = Vec::<Pos2>::new();
        for paint in &output.shapes {
            match &paint.shape {
                Shape::Path(path)
                    if path.stroke.color == egui::epaint::ColorMode::Solid(colors[0]) =>
                {
                    paths.push(&path.points)
                }
                Shape::Circle(circle) if circle.fill == colors[0] => dots += 1,
                Shape::LineSegment { points, stroke } if stroke.color == colors[1] => {
                    dashed.extend(points)
                }
                _ => {}
            }
        }
        assert_eq!(
            paths.iter().map(|path| path.len()).collect::<Vec<_>>(),
            [2, 2]
        );
        assert_eq!(dots, 2);
        assert_eq!(paths[0][0].y - paths[0][1].y, CORE_PLOT_HEIGHT - 4.0);
        let second_peak_x = paths[0][1].x * 2.0 - paths[0][0].x;
        assert!(dashed.iter().any(|point| {
            point.x >= second_peak_x
                && point.x < second_peak_x + 10.0
                && (point.y - paths[0][1].y).abs() < 0.1
        }));
    }

    #[test]
    fn compact_readings_fit_without_eliding_their_units() {
        let mut sample = point(Duration::ZERO);
        sample.receive = Some(1023.9);
        sample.send = Some(1023.9 * 1024.0);
        sample.disk_transfers = Some(123_456.7);
        sample.disk_idle = false;
        sample.disk = Some(987.6);
        sample.sensors.push((
            1,
            GpuSensors {
                core_mhz: Some(3890.0),
                voltage_mv: Some(1225.0),
                fan_rpm: Some(0.0),
                ..Default::default()
            },
        ));
        let mut history = History::default();
        history.push(sample);
        let cards = [
            Card::Network,
            Card::DiskTransfers,
            Card::Sensor(Sensor::CoreClock),
            Card::Sensor(Sensor::Voltage),
            Card::Sensor(Sensor::Fan),
            Card::Disk,
        ];
        for (width, scale) in [(340.0, 1.0), (360.0, 1.5)] {
            for (stacked, focus_mode) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let ctx = egui::Context::default();
                theme::install(&ctx, None);
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, 1050.0))),
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(scale);
                let reorder = Cell::new(None);
                let output = ctx.run(input, |ctx| {
                    egui::CentralPanel::default()
                        .frame(theme::panel(Color32::BLACK, 12))
                        .show(ctx, |ui| {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                history.show(
                                    ui,
                                    Range::Minute,
                                    Layout {
                                        compact: true,
                                        cards: Some(&cards),
                                        stacked,
                                        reorder: (!focus_mode).then_some(&reorder),
                                        sensor_adapter: Some(1),
                                        ..Default::default()
                                    },
                                );
                            });
                        });
                });
                for expected in [
                    "Receive 1023.9 KiB/s",
                    "Send 1023.9 MiB/s",
                    "123456.7 transfers/s",
                    "3890 MHz",
                    "1225 mV",
                    "0 RPM",
                    "987.6 ms",
                ] {
                    let (text, clip) = output.shapes.iter().find_map(|shape| match &shape.shape {
                        Shape::Text(text) if text.galley.text() == expected => Some((text, shape.clip_rect)),
                        _ => None,
                    }).unwrap_or_else(|| panic!("missing {expected} in {width}pt-{scale}x, {stacked:?} stacked, {focus_mode:?} focus"));
                    assert!(!text.galley.elided, "elided {expected}");
                    assert!(
                        clip.expand(0.5).contains_rect(text.visual_bounding_rect()),
                        "clipped {expected} in {width}pt-{scale}x, {stacked:?} stacked, {focus_mode:?} focus"
                    );
                    assert!(
                        text.galley.job.sections[0].format.font_id.size >= 12.0,
                        "too small to read: {expected}"
                    );
                }
            }
        }
    }

    #[test]
    fn catalog_has_unique_cards_and_reads_only_their_sampled_sources() {
        use crate::monitor_cards::CATEGORIES;
        let catalog: Vec<_> = CATEGORIES
            .iter()
            .flat_map(|group| group.cards)
            .copied()
            .collect();
        let unique: std::collections::HashSet<_> = catalog.iter().copied().collect();
        assert_eq!(unique.len(), 24);
        assert_eq!(catalog.len(), unique.len());
        let mut reading = point(Duration::ZERO);
        reading.ram_available = Some(12.0);
        assert_eq!(
            Metric::for_card(Card::RamAvailable, None, None)
                .unwrap()
                .value(&reading),
            Some(12.0)
        );
        assert_eq!(
            Metric::for_card(Card::DiskTransfers, None, None)
                .unwrap()
                .reading(&reading),
            "0.0 transfers/s"
        );
        assert_eq!(
            Metric::for_card(Card::NetworkReceive, None, None)
                .unwrap()
                .reading(&reading),
            "0.0 KiB/s"
        );
        assert_eq!(
            Metric::for_card(Card::NetworkSend, None, None)
                .unwrap()
                .reading(&reading),
            "Unavailable"
        );
        assert_eq!(
            Metric::for_card(Card::Sensor(Sensor::Voltage), None, None)
                .unwrap()
                .reading(&reading),
            "Unavailable"
        );
    }

    #[test]
    fn a_grip_drag_reorders_the_live_chart_on_pointer_release() {
        let ctx = egui::Context::default();
        let mut history = History::default();
        history.push(point(Duration::ZERO));
        let cards = [Card::Cpu, Card::Ram, Card::Gpu];
        let reorder = Cell::new(None);
        let run = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(500.0, 500.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            history.show(
                                ui,
                                Range::Minute,
                                Layout {
                                    cards: Some(&cards),
                                    compact: true,
                                    stacked: true,
                                    reorder: Some(&reorder),
                                    ..Default::default()
                                },
                            );
                        });
                    });
                },
            )
        };
        let output = run(Vec::new());
        let dots: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|item| match &item.shape {
                Shape::Circle(circle) if circle.radius == 1.1 => Some(circle.center),
                _ => None,
            })
            .collect();
        assert_eq!(dots.len(), 18);
        let start = dots[0] + egui::vec2(2.0, 4.0);
        let end = dots[12] + egui::vec2(30.0, 45.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(vec![egui::Event::PointerMoved(start), button(start, true)]);
        run(vec![egui::Event::PointerMoved(end)]);
        run(vec![button(end, false)]);
        let mut moved = cards;
        assert!(
            reorder
                .get()
                .expect("grip released over the third card")
                .apply(&mut moved)
        );
        assert_eq!(moved, [Card::Ram, Card::Gpu, Card::Cpu]);
    }

    #[test]
    fn history_is_bounded_by_sample_count_and_elapsed_time_and_can_clear() {
        let mut history = History::default();
        let start = Duration::ZERO;
        for second in 0..=240 {
            history.push(point(start + Duration::from_secs(second)));
        }
        assert_eq!(history.0.len(), CAPACITY);
        assert_eq!(history.0.front().unwrap().at, start + RETENTION);
        history.push(point(start + Duration::from_secs(400)));
        assert_eq!(history.0.len(), 1);
        history.clear();
        assert!(history.0.is_empty());
    }

    #[test]
    fn chart_labels_and_segments_preserve_measurement_semantics() {
        let first = Duration::ZERO;
        let next = first + Duration::from_secs(1);
        let late = first + Duration::from_secs(3);
        assert!(joins(Some(first), next, Some(0.0)));
        assert!(!joins(Some(first), next, None));
        assert!(!joins(Some(first), late, Some(0.0)));
        assert!(!joins(None, next, Some(0.0)));
        assert_eq!(Range::default().seconds(), 60);
        assert_eq!(Metric::Cpu.format(Some(0.0)), "0.0%");
        assert_eq!(Metric::Disk.format(Some(1.25)), "1.2 ms");
        assert_eq!(
            Metric::Disk.sample_label(&point(next), 1.0),
            "1.0 s ago · No transfers"
        );
        assert_eq!(
            Metric::Network.sample_label(&point(next), 1.0),
            "1.0 s ago · Receive 0.0 KiB/s · Send Unavailable"
        );
    }

    #[test]
    fn disk_marks_idle_separately_from_a_measured_zero_and_a_missing_sample() {
        let at = Duration::ZERO;
        let mut history = History::default();
        let mut measured = point(at);
        measured.disk = Some(0.0);
        measured.disk_idle = false;
        history.push(measured);
        history.push(point(at + Duration::from_secs(1)));
        history.push(point(at + Duration::from_secs(2)));
        let mut missing = point(at + Duration::from_secs(3));
        missing.disk_idle = false;
        history.push(missing);
        history.push(point(at + Duration::from_secs(4)));
        let mut resumed = point(at + Duration::from_secs(7));
        resumed.resumed = true;
        history.push(resumed);

        let ctx = egui::Context::default();
        theme::install(
            &ctx,
            Some((theme::Base::Dark, theme::base_palette(theme::Base::Dark))),
        );
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                history.card(
                    ui,
                    Range::Minute,
                    Metric::Disk,
                    &Layout::default(),
                    ChartRow {
                        disk: true,
                        ..ChartRow::default()
                    },
                );
            });
        });
        let filled = |color| {
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    Shape::Rect(mark) if mark.fill == color => Some(mark.rect),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let latency = filled(Metric::Disk.colors(theme::Base::Dark).0);
        let idle = filled(theme::palette(&ctx).accent);
        // The only numeric glyph is a measured zero. Idle intervals group into a
        // lower band with real gaps for the missing sample and the sampling pause.
        assert_eq!(latency.len(), 1);
        assert_eq!(latency[0].height(), 1.5);
        assert_eq!(idle.len(), 3);
        assert!(idle[0].top() > latency[0].bottom());
        assert!(idle[0].width() > idle[1].width() * 1.9);
        assert!(idle[0].right() < idle[1].left());
        assert!(idle[1].right() < idle[2].left());
    }

    #[test]
    fn undervolt_graphs_keep_adapter_histories_separate_and_label_small_changes() {
        let mut reading = point(Duration::ZERO);
        reading.sensors.push((
            12,
            GpuSensors {
                voltage_mv: Some(694.0),
                fan_rpm: Some(0.0),
                ..GpuSensors::default()
            },
        ));
        let voltage = Metric::Sensor(Sensor::Voltage, Some(12));
        assert_eq!(voltage.reading(&reading), "694 mV");
        assert_eq!(
            Metric::Sensor(Sensor::Voltage, Some(13)).value(&reading),
            None
        );
        assert_eq!(
            Metric::Sensor(Sensor::Fan, Some(12)).reading(&reading),
            "0 RPM"
        );
        assert_eq!(
            Metric::Sensor(Sensor::Hotspot, Some(12)).reading(&reading),
            "Unavailable"
        );
        assert_eq!(
            voltage.axis_bounds(Some(692.0), Some(700.0)),
            (675.0, 725.0)
        );
        assert_eq!(
            Metric::Sensor(Sensor::Load, Some(12)).axis_bounds(None, None),
            (0.0, 100.0)
        );
    }

    #[test]
    fn selection_keeps_the_clicked_interval_after_new_samples_and_skips_empty_time() {
        let start = Duration::ZERO;
        let mut history = History::default();
        let mut clicked = point(start);
        clicked.cpu = Some(17.0);
        clicked.attribution.disk = Some(("Fixture disk".into(), 12.0));
        history.push(clicked);
        let mut recording = History::default();
        recording.push(point(start + Duration::from_secs(5)));
        history.append(&mut recording);
        assert!(recording.0.is_empty());

        let x_at = |at: Duration| at.saturating_sub(start).as_secs_f32() * 10.0;
        assert!(nearest_point(history.0.iter(), 25.0, 10.0, x_at).is_none());
        let selection = Selection {
            metric: Metric::Cpu,
            point: nearest_point(history.0.iter(), 3.0, 10.0, x_at)
                .unwrap()
                .clone(),
        };
        history.push(point(start + Duration::from_secs(121)));
        assert_eq!(
            history.0.front().unwrap().at,
            start + Duration::from_secs(5)
        );
        assert_eq!(selection.metric.reading(&selection.point), "17.0%");
        assert_eq!(
            selection.point.attribution.disk,
            Some(("Fixture disk".into(), 12.0))
        );
    }

    #[test]
    fn chart_cards_fit_a_scaled_narrow_viewport() {
        let ctx = egui::Context::default();
        theme::install(
            &ctx,
            Some((theme::Base::Dark, theme::base_palette(theme::Base::Dark))),
        );
        let mut history = History::default();
        history.push(point(Duration::ZERO));
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(600.0, 880.0))),
            ..egui::RawInput::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(1.5);
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default()
                .frame(theme::panel(theme::palette(ctx).canvas, 18))
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        history.show(
                            ui,
                            Range::Minute,
                            Layout {
                                cpu_detail: "16 logical processors reporting",
                                ram_detail: "Windows-visible physical memory",
                                ..Layout::default()
                            },
                        );
                    });
                });
        });
        assert_eq!(output.pixels_per_point, 1.5);
        for title in [
            "CPU usage",
            "Memory used",
            "GPU activity",
            "Disk latency",
            "Network traffic",
        ] {
            assert!(
                output.shapes.iter().any(|shape| match &shape.shape {
                    Shape::Text(text) if text.galley.text() == title =>
                        text.visual_bounding_rect().right() < 600.0,
                    _ => false,
                }),
                "missing or clipped {title}"
            );
        }
    }

    #[test]
    fn gaming_grid_stays_aligned_with_missing_readings_and_idle_disks() {
        let mut measured = point(Duration::ZERO);
        measured.gaming = Gaming {
            gpu_3d: Some(("AMD Radeon RX 7900 XT".into(), "3D".into(), 53.0)),
            cpu_peak: Some(((0, 3), 81.2)),
            vram: Some(VideoMemory {
                adapter: "AMD Radeon RX 7900 XT".into(),
                node: 0,
                used_gib: 14.5,
                total_gib: Some(20.0),
            }),
        };
        measured.disk_idle = false;
        measured.disk = Some(2.3);
        measured.receive = Some(12_345.6);
        measured.send = Some(1_245.3);
        let render = |reading: Point, width, compact, stacked| {
            let ctx = egui::Context::default();
            let palette = theme::base_palette(theme::Base::Dark);
            theme::install(&ctx, Some((theme::Base::Dark, palette)));
            let mut history = History::default();
            history.push(reading);
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, 1400.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        history.show(
                            ui,
                            Range::Minute,
                            Layout {
                                profile: Profile::Gaming,
                                compact,
                                stacked,
                                ..Layout::default()
                            },
                        );
                    });
                },
            );
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    Shape::Rect(rect)
                        if rect.fill == palette.surface && rect.stroke.color == palette.border =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let mut missing = point(Duration::ZERO);
        missing.ram = None;
        for (width, compact, stacked, columns) in [
            (1000.0, false, false, 3),
            (560.0, true, false, 2),
            (360.0, true, false, 2),
            (360.0, true, true, 1),
        ] {
            let cards = render(measured.clone(), width, compact, stacked);
            assert_eq!(cards.len(), 6, "{width} points: {cards:?}");
            assert_eq!(cards, render(missing.clone(), width, compact, stacked));
            assert!(cards[0].width() > width - 30.0);
            assert!(cards[0].bottom() < cards[1].top());
            for row in cards[1..].chunks(columns) {
                for card in row {
                    assert!((card.top() - row[0].top()).abs() < 0.5, "{row:?}");
                    assert!((card.bottom() - row[0].bottom()).abs() < 0.5, "{row:?}");
                    assert!(card.right() <= width);
                }
            }
        }
        assert_eq!(network_reading(Some(1024.0)), "1.0 MiB/s");
        assert_eq!(network_reading(Some(0.0)), "0.0 KiB/s");
        assert_eq!(network_reading(None), "Unavailable");
    }
}
