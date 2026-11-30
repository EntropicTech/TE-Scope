use crate::{
    GIB, charts,
    monitor_cards::Card,
    monitor_layout::MonitorLayouts,
    telemetry_labels::{cpu_label, cpu_number, gpu_model},
    telemetry_profiles::{GameRequest, OptionalMetrics, Profile, Request, Undervolt},
    telemetry_service::{CaptureAction, Client, Snapshot},
    theme,
};
use eframe::egui;
use optimizer_windows::{
    PhysicalMemory, SystemCpuSampler,
    amd_sensors::{Adapter as RadeonAdapter, Sample as AmdSample},
    cpu_topology::{LogicalProcessor, logical_processors},
    game_frames::{self, GameWindow, Status as FrameStatus, Target as GameTarget},
    gpu_sensor_host,
    gpu_telemetry::{Adapter, adapters},
    network_telemetry::{InterfaceRate, NetworkSampler},
    pdh_telemetry::{CounterFrame, CounterSampler, CounterValue},
    process_telemetry::{ProcessFrame, ProcessMetric, ProcessSampler},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
    time::Duration,
};
use time::OffsetDateTime;

pub(crate) type CpuId = (u32, u32);

#[derive(Default)]
pub struct LiveTelemetry {
    client: Client,
    range: charts::Range,
    display: Display,
    selection: Option<charts::Selection>,
    view: Request,
    undervolt: Undervolt,
    game: GameSelection,
    always_on_top: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Frame {
    counters: Option<CounterFrame>,
    cpu_readings: Vec<(CpuId, f64)>,
    #[serde(skip)]
    pub processes: Option<ProcessFrame>,
    network: Option<Vec<InterfaceRate>>,
    gpu: Option<Vec<GpuAdapter>>,
    pub memory: Option<PhysicalMemory>,
    pub cpu_count: usize,
    pub disk_transfers_per_second: Option<f64>,
    pub network_bytes_per_second: [Option<f64>; 2],
    cpu_topology: Arc<CpuTopology>,
    pub(crate) amd: SensorFrame,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<(GameTarget, FrameStatus)>,
    warming_up: bool,
    elapsed: Option<Duration>,
}

impl Frame {
    pub(crate) fn show_cpu_cores(
        &self,
        ui: &mut egui::Ui,
        history: &charts::History,
        range: charts::Range,
    ) {
        show_cpu(
            ui,
            &self.cpu_readings,
            &self.cpu_topology,
            self.warming_up,
            history,
            range,
        );
    }
}

pub(crate) struct Reading {
    pub frame: Frame,
    pub point: charts::Point,
}

#[derive(Default)]
pub(crate) struct Display {
    frame: Option<Arc<Frame>>,
    history: charts::History,
    last_amd: Option<AmdSample>,
}

impl Display {
    fn apply(&mut self, updates: &mut Snapshot) {
        for point in updates.points.drain(..) {
            self.history.push(point);
        }
        if let Some(frame) = updates.frame.take() {
            self.frame = Some(frame);
        }
        if let Some(sample) = updates.last_amd.take() {
            self.last_amd = Some(sample);
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct CpuTopology {
    #[serde(with = "cpu_map")]
    processors: BTreeMap<CpuId, Option<LogicalProcessor>>,
    preferred_classes: BTreeMap<u32, [u8; 2]>,
    #[serde(skip)]
    core_tiles: OnceLock<Vec<CoreTile>>,
}

#[derive(Clone)]
struct CoreTile {
    title: String,
    location: Option<(u32, u8)>,
    preference: Option<&'static str>,
    threads: Vec<CpuId>,
}

#[derive(Default)]
struct GameSelection {
    selected: Option<GameWindow>,
    picker: Option<Vec<GameWindow>>,
    attempt: u64,
}

impl GameSelection {
    fn request(&self) -> Option<GameRequest> {
        self.selected.as_ref().map(|game| GameRequest {
            target: game.target,
            attempt: self.attempt,
        })
    }

    fn show(&mut self, ui: &mut egui::Ui, latest: Option<(GameTarget, FrameStatus)>) {
        let mut clear = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(game) = &self.selected {
                target_label(ui, "Game", &game.title);
            }
            if ui
                .button(if self.selected.is_some() {
                    "Change game…"
                } else {
                    "Choose game…"
                })
                .clicked()
            {
                self.picker = Some(game_frames::windows());
            }
            if self.selected.is_some() && ui.button("Stop tracking").clicked() {
                clear = true;
            }
        });
        if clear {
            self.selected = None;
            ui.ctx().request_repaint();
        }
        let Some(selected) = &self.selected else {
            theme::muted(ui, "Choose the running DirectX game to measure its frames.");
            return;
        };
        let status = latest
            .filter(|(target, _)| *target == selected.target)
            .map_or(FrameStatus::Waiting, |(_, status)| status);
        match status {
            FrameStatus::Live(rates) if rates.low_fps.is_none() => {
                theme::muted(ui, "Measuring game frames. The 1% low needs 100 intervals.")
            }
            FrameStatus::Live(_) => {}
            FrameStatus::Inactive | FrameStatus::Waiting => {
                theme::muted(ui, "Waiting for DirectX presents from this game.")
            }
            FrameStatus::Exited => theme::muted(
                ui,
                "The selected game closed. Choose its window again after relaunching.",
            ),
            FrameStatus::Error(5) => theme::muted(
                ui,
                "Windows denied frame tracing. This account needs permission to run an ETW session.",
            ),
            FrameStatus::Error(code) => {
                theme::muted(
                    ui,
                    format!("Windows frame tracing is unavailable ({code})."),
                );
                if ui.button("Retry frame tracing").clicked() {
                    self.attempt = self.attempt.wrapping_add(1);
                    ui.ctx().request_repaint();
                }
            }
        }
    }

    fn show_picker(&mut self, ctx: &egui::Context) -> bool {
        let Some(windows) = &mut self.picker else {
            return false;
        };
        let modal = egui::Modal::new(egui::Id::new("choose running game")).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 44.0).clamp(250.0, 510.0));
            ui.heading("Choose a game window");
            theme::muted(
                ui,
                "Frame cards follow the selected running game when other windows get focus.",
            );
            let mut picked = None;
            egui::ScrollArea::vertical()
                .max_height((ctx.screen_rect().height() - 165.0).clamp(90.0, 390.0))
                .show(ui, |ui| {
                    if windows.is_empty() {
                        theme::muted(ui, "No windows found. Open your game and refresh the list.");
                    }
                    for (index, window) in windows.iter().enumerate() {
                        if ui
                            .push_id(index, |ui| {
                                ui.selectable_label(false, &window.title)
                                    .on_hover_text(&window.title)
                                    .clicked()
                            })
                            .inner
                        {
                            picked = Some(index);
                        }
                    }
                });
            ui.horizontal(|ui| {
                if ui.button("Refresh windows").clicked() {
                    *windows = game_frames::windows();
                }
                (picked, ui.button("Cancel").clicked())
            })
            .inner
        });
        if let Some(index) = modal.inner.0 {
            self.selected = Some(windows.swap_remove(index));
            self.picker = None;
            self.attempt = self.attempt.wrapping_add(1);
            true
        } else {
            if modal.inner.1 || modal.should_close() {
                self.picker = None;
            }
            false
        }
    }
}

mod cpu_map {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<CpuId, Option<LogicalProcessor>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(map)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<CpuId, Option<LogicalProcessor>>, D::Error> {
        let entries = Vec::<(CpuId, Option<LogicalProcessor>)>::deserialize(deserializer)?;
        Ok(entries.into_iter().collect())
    }
}

#[derive(Default)]
pub(crate) struct FrameBuilder {
    gpu_adapters: BTreeMap<(u32, u32), Adapter>,
    cpu_topology: Arc<CpuTopology>,
}

impl FrameBuilder {
    pub fn new() -> Self {
        Self {
            gpu_adapters: adapters(),
            cpu_topology: Arc::new(CpuTopology::new(logical_processors())),
        }
    }

    pub fn build(
        &mut self,
        at: Duration,
        observed_at: OffsetDateTime,
        elapsed: Option<Duration>,
        measurements: Measurements,
    ) -> Reading {
        let Measurements {
            mut counters,
            machine_cpu_busy,
            network,
            processes,
            memory,
            amd,
        } = measurements;
        let gpu = counters
            .as_mut()
            .and_then(|sample| sample.gpu_engines.take())
            .map(|values| group_gpu(&values, &self.gpu_adapters));
        let cpu_values = counters.as_mut().and_then(|sample| sample.cpu.take());
        let (cpu, cpu_readings) =
            cpu_busy(machine_cpu_busy, cpu_values.as_deref().unwrap_or_default());
        for &(id, _) in &cpu_readings {
            if !self.cpu_topology.processors.contains_key(&id) {
                let topology = Arc::make_mut(&mut self.cpu_topology);
                topology.processors.insert(id, None);
                topology.core_tiles.take();
            }
        }
        let cpu_count = cpu_readings.len();
        let vram = counters
            .as_mut()
            .and_then(|frame| frame.gpu_memory.take())
            .and_then(|values| peak_vram(&values, &self.gpu_adapters));
        let disk_transfers = counters
            .as_ref()
            .and_then(|frame| frame.disk_transfers.as_deref());
        let disks = pairs(
            counters
                .as_ref()
                .and_then(|frame| frame.disk_latency.as_deref()),
            disk_transfers,
        );
        let peak_disk = disks
            .iter()
            .filter_map(|(&(name, ordinal), &rates)| {
                let (latency, transfers) = disk_latency(rates)?;
                Some((name, ordinal, latency, transfers))
            })
            .max_by(|left, right| left.2.total_cmp(&right.2));
        let peak_gpu = gpu
            .as_deref()
            .unwrap_or_default()
            .iter()
            .max_by(|left, right| left.busiest.total_cmp(&right.busiest));
        let gaming = charts::Gaming {
            cpu_peak: cpu_readings
                .iter()
                .copied()
                .max_by(|left, right| left.1.total_cmp(&right.1)),
            gpu_3d: gpu
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter_map(|adapter| {
                    let (busy, engine) = adapter.three_d.as_ref()?;
                    Some((adapter, engine, *busy))
                })
                .max_by(|left, right| left.2.total_cmp(&right.2))
                .map(|(adapter, engine, busy)| (adapter.name.clone(), engine.clone(), busy)),
            vram,
        };
        let disk_transfers_per_second = disk_transfer_total(disk_transfers, &disks);
        let network_bytes_per_second = [
            interface_total(network.as_deref(), |interface| interface.receive),
            interface_total(network.as_deref(), |interface| interface.send),
        ];
        let point = charts::Point {
            at,
            sampled_at: at,
            resumed: false,
            observed_at,
            cpu,
            thread_usage: cpu_readings
                .iter()
                .map(|&(id, busy)| (id, (busy * 10.0).round() as u16))
                .collect(),
            ram: memory
                .as_ref()
                .and_then(memory_used)
                .map(|(used, total)| used as f64 / total as f64 * 100.0),
            ram_available: memory.as_ref().and_then(|memory| {
                memory_used(memory).map(|(used, total)| (total - used) as f64 / GIB)
            }),
            gpu: peak_gpu.map(|adapter| adapter.busiest),
            disk: peak_disk.map(|(_, _, latency, _)| latency),
            disk_transfers: disk_transfers_per_second,
            disk_idle: disk_transfers_per_second == Some(0.0),
            receive: network_bytes_per_second[0].map(|rate| rate / 1024.0),
            send: network_bytes_per_second[1].map(|rate| rate / 1024.0),
            game: None,
            gaming,
            sensors: amd
                .samples()
                .iter()
                .map(|sample| (sample.id, sample.sensors))
                .collect(),
            attribution: charts::Attribution {
                disk: peak_disk.map(|(name, ordinal, _, transfers)| {
                    (format!("Disk {}", instance_label(name, ordinal)), transfers)
                }),
                gpu: peak_gpu.map(|adapter| (adapter.name.clone(), adapter.busiest_engine.clone())),
            },
        };
        Reading {
            frame: Frame {
                counters,
                cpu_readings,
                processes,
                network,
                gpu,
                memory,
                cpu_count,
                disk_transfers_per_second,
                network_bytes_per_second,
                cpu_topology: Arc::clone(&self.cpu_topology),
                amd,
                game: None,
                warming_up: elapsed.is_none(),
                elapsed,
            },
            point,
        }
    }
}

impl CpuTopology {
    fn new(processors: BTreeMap<CpuId, LogicalProcessor>) -> Self {
        let mut classes = BTreeMap::<_, BTreeSet<_>>::new();
        for (&(group, _), processor) in &processors {
            classes
                .entry(group)
                .or_default()
                .insert(processor.scheduling_class);
        }
        let preferred_classes = classes
            .into_iter()
            .filter_map(|(group, classes)| {
                let mut highest_first = classes.into_iter().rev();
                Some((group, [highest_first.next()?, highest_first.next()?]))
            })
            .collect();
        Self {
            processors: processors
                .into_iter()
                .map(|(id, info)| (id, Some(info)))
                .collect(),
            preferred_classes,
            core_tiles: OnceLock::new(),
        }
    }

    fn cores(&self) -> &[CoreTile] {
        self.core_tiles.get_or_init(|| {
            let mut physical = BTreeMap::<(u32, u8), Vec<CpuId>>::new();
            let mut unknown = Vec::new();
            for (&id, processor) in &self.processors {
                if let Some(info) = processor {
                    physical.entry((id.0, info.core)).or_default().push(id);
                } else {
                    unknown.push(CoreTile {
                        title: cpu_label(id),
                        location: None,
                        preference: None,
                        threads: vec![id],
                    });
                }
            }
            physical
                .into_iter()
                .enumerate()
                .map(|(index, (location, threads))| CoreTile {
                    title: format!("Core {}", index + 1),
                    location: Some(location),
                    preference: self.core_preference(location.0, &threads),
                    threads,
                })
                .chain(unknown)
                .collect()
        })
    }

    fn core_preference(&self, group: u32, threads: &[CpuId]) -> Option<&'static str> {
        let class = |id| {
            self.processors
                .get(id)
                .and_then(Option::as_ref)
                .map(|info| info.scheduling_class)
        };
        let first = class(threads.first()?)?;
        let &[preferred, next] = self.preferred_classes.get(&group)?;
        if threads.iter().skip(1).any(|id| class(id) != Some(first)) {
            return None;
        }
        match first {
            class if class == preferred => Some("Preferred"),
            class if class == next => Some("Next tier"),
            _ => None,
        }
    }
}

pub(crate) struct Sampler {
    counters: Option<CounterSampler>,
    cpu: SystemCpuSampler,
    network: NetworkSampler,
    processes: ProcessSampler,
    amd: Option<(u64, Option<gpu_sensor_host::Client>)>,
}

#[derive(Default)]
pub(crate) struct Measurements {
    pub counters: Option<CounterFrame>,
    pub machine_cpu_busy: Option<f64>,
    pub network: Option<Vec<InterfaceRate>>,
    pub processes: Option<ProcessFrame>,
    pub memory: Option<PhysicalMemory>,
    pub amd: SensorFrame,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) enum SensorFrame {
    #[default]
    Inactive,
    Unavailable,
    Sample(Vec<AmdSample>),
}

impl SensorFrame {
    pub(crate) fn samples(&self) -> &[AmdSample] {
        match self {
            Self::Sample(samples) => samples,
            _ => &[],
        }
    }
}

#[derive(Default)]
pub(crate) struct CollectorRequest {
    pub gpu_memory: bool,
    pub sensors: Vec<Option<i32>>,
    pub sensor_retry: u64,
}

impl CollectorRequest {
    pub(crate) fn add(&mut self, request: Request) {
        self.gpu_memory |= request.wants_vram();
        if request.wants_radeon() {
            self.sensor_retry = self.sensor_retry.max(request.sensor_retry);
            if self.sensors.len() < 2 && !self.sensors.contains(&request.amd_adapter) {
                self.sensors.push(request.amd_adapter);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn monitor_requests_optional_providers_from_cards_instead_of_seed_profile() {
    let mut combined = CollectorRequest::default();
    combined.add(Request {
        profile: Profile::Gaming,
        monitor: Some(OptionalMetrics::default()),
        ..Default::default()
    });
    assert!(!combined.gpu_memory && combined.sensors.is_empty());
    combined.add(Request {
        monitor: Some(OptionalMetrics {
            vram: true,
            radeon: true,
            game: false,
        }),
        amd_adapter: Some(7),
        ..Default::default()
    });
    assert!(combined.gpu_memory);
    assert_eq!(combined.sensors, [Some(7)]);
}

impl Sampler {
    pub(crate) fn new() -> Self {
        Self {
            counters: CounterSampler::new().ok(),
            cpu: SystemCpuSampler::default(),
            network: NetworkSampler::default(),
            processes: ProcessSampler::default(),
            amd: None,
        }
    }

    pub(crate) fn sample(
        &mut self,
        request: &CollectorRequest,
        record_processes: bool,
    ) -> Measurements {
        let amd = if !request.sensors.is_empty() {
            if self
                .amd
                .as_ref()
                .is_some_and(|(attempt, _)| *attempt < request.sensor_retry)
            {
                self.amd = None;
            }
            let (_, client) = self.amd.get_or_insert_with(|| {
                (request.sensor_retry, gpu_sensor_host::Client::start().ok())
            });
            let mut samples = Vec::<AmdSample>::with_capacity(request.sensors.len());
            if let Some(link) = client.as_mut() {
                for &id in &request.sensors {
                    let requested =
                        id.or_else(|| samples.first()?.adapters.first().map(|adapter| adapter.id));
                    if samples.iter().any(|sample| Some(sample.id) == requested) {
                        continue;
                    }
                    if let Some(sample) = link.sample(id) {
                        if !samples.iter().any(|item: &AmdSample| item.id == sample.id) {
                            samples.push(sample);
                        }
                    } else {
                        *client = None;
                        break;
                    }
                }
            }
            if samples.is_empty() {
                *client = None;
                SensorFrame::Unavailable
            } else {
                SensorFrame::Sample(samples)
            }
        } else {
            self.amd = None;
            SensorFrame::Inactive
        };
        Measurements {
            machine_cpu_busy: self.cpu.sample(),
            counters: self
                .counters
                .as_mut()
                .map(|counters| counters.sample(request.gpu_memory)),
            network: self.network.sample().ok(),
            processes: if record_processes {
                self.processes.sample().ok()
            } else {
                None
            },
            memory: PhysicalMemory::read().ok(),
            amd,
        }
    }
}

impl LiveTelemetry {
    pub fn with_always_on_top(always_on_top: bool) -> Self {
        Self {
            always_on_top,
            ..Self::default()
        }
    }

    pub fn always_on_top(&self) -> bool {
        self.always_on_top
    }

    pub fn show_pin_control(&mut self, ui: &mut egui::Ui) -> bool {
        crate::telemetry_profiles::pin_window(ui, &mut self.always_on_top, "Always on top")
    }

    pub fn profile(&self) -> Profile {
        self.view.profile
    }

    pub fn set_monitor_metrics(&mut self, metrics: OptionalMetrics) {
        self.view.monitor = Some(metrics);
        self.view.game = if metrics.game {
            self.game.request()
        } else {
            None
        };
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    pub fn selected_radeon(&self) -> Option<&RadeonAdapter> {
        if !self.view.wants_radeon() {
            return None;
        }
        let catalog = self
            .display
            .frame
            .as_ref()
            .and_then(|frame| frame.amd.samples().first())
            .or(self.display.last_amd.as_ref())?;
        match self.view.amd_adapter {
            Some(id) => catalog.adapters.iter().find(|adapter| adapter.id == id),
            None => catalog.adapters.first(),
        }
    }

    pub fn disconnected(&self) -> bool {
        self.client.error.is_some()
    }

    pub fn update(
        &mut self,
        ctx: &egui::Context,
        visible: bool,
        dashboard: bool,
        poll_hidden: bool,
        action: Option<CaptureAction>,
    ) -> Option<Snapshot> {
        if !visible {
            self.selection = None;
        }
        let mut snapshot = self.client.update(
            ctx,
            visible.then_some(self.view),
            dashboard,
            poll_hidden,
            action,
        )?;
        self.display.apply(&mut snapshot);
        Some(snapshot)
    }

    pub fn show_inspection(&mut self, ctx: &egui::Context) {
        if self
            .selection
            .as_ref()
            .is_some_and(|selection| selection.show(ctx))
        {
            self.selection = None;
        }
        if self.game.show_picker(ctx) {
            self.selection = None;
            ctx.request_repaint();
        }
    }

    pub fn inspecting(&self) -> bool {
        self.selection.is_some() || self.game.picker.is_some()
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        visible: bool,
        mut monitor: Option<&mut MonitorLayouts>,
        focus_mode: bool,
    ) {
        if !visible {
            ui.label("Sampling pauses when you minimize this window or switch tabs.");
            return;
        }
        if let Some(error) = &self.client.error {
            ui.label(format!("Live telemetry unavailable. {error}"));
            if !focus_mode && ui.button("Reconnect telemetry").clicked() {
                self.client.error = None;
                ui.ctx().request_repaint();
            }
        }
        let compact = monitor.is_some();
        if !compact && theme::card(ui, |ui| self.view.profile.pick(ui, &mut self.always_on_top)) {
            self.selection = None;
        }
        if monitor
            .as_ref()
            .is_some_and(|layouts| layouts.metrics().game)
        {
            if focus_mode {
                if let Some(game) = &self.game.selected {
                    ui.horizontal(|ui| target_label(ui, "Game", &game.title));
                }
            } else {
                self.game
                    .show(ui, self.display.frame.as_ref().and_then(|frame| frame.game));
            }
        }
        let Some(frame) = &self.display.frame else {
            ui.label("Collecting the first sample…");
            return;
        };
        let age = self
            .display
            .history
            .latest_sample()
            .map(|at| optimizer_windows::telemetry_pipe::boot_time().saturating_sub(at))
            .filter(|age| *age > Duration::from_millis(2500));
        if focus_mode {
            if let Some(age) = age {
                ui.small(format!("Last sample {} s ago", age.as_secs()));
            }
        } else {
            ui.horizontal_wrapped(|ui| {
                charts::Range::picker(&mut self.range, ui);
                ui.separator();
                if let Some(age) = age {
                    ui.small(format!("Last sample {} s ago", age.as_secs()));
                } else if let Some(interval) = frame.elapsed {
                    ui.label(
                        egui::RichText::new("Live")
                            .small()
                            .color(theme::palette(ui.ctx()).accent),
                    )
                    .on_hover_text(format!("Latest interval {:.1} s", interval.as_secs_f64()));
                } else {
                    ui.small("Measuring rates…")
                        .on_hover_text("Waiting for a second sample to calculate rates.");
                }
                if compact {
                    crate::telemetry_profiles::pin_window(
                        ui,
                        &mut self.always_on_top,
                        "Always on top",
                    );
                }
            });
        }
        let cards = monitor.as_ref().map(|layouts| layouts.cards());
        if cards.is_some_and(<[_]>::is_empty) {
            theme::muted(
                ui,
                if focus_mode {
                    "This template has no cards. Exit focus mode to add readings."
                } else {
                    "This template has no cards. Open Edit cards to add readings."
                },
            );
            return;
        }
        let mut sensor_adapter = None;
        let wants_sensors = cards.map_or(self.view.profile == Profile::Undervolt, |cards| {
            cards.iter().any(|card| matches!(card, Card::Sensor(_)))
        });
        if wants_sensors {
            let selected = self.selected_radeon().map(|adapter| adapter.id);
            let current = frame
                .amd
                .samples()
                .iter()
                .find(|sample| Some(sample.id) == selected);
            if let Some(sample) = current
                .or_else(|| frame.amd.samples().first())
                .or(self.display.last_amd.as_ref())
            {
                if !focus_mode {
                    self.undervolt
                        .show(ui, &mut self.view.amd_adapter, sample, current.is_some());
                }
                sensor_adapter = self
                    .view
                    .amd_adapter
                    .or_else(|| sample.adapters.first().map(|adapter| adapter.id));
                if focus_mode
                    && let Some(adapter) = sample
                        .adapters
                        .iter()
                        .find(|adapter| Some(adapter.id) == sensor_adapter)
                {
                    ui.horizontal(|ui| target_label(ui, "GPU", &gpu_model(&adapter.name)));
                }
            }
        }
        if wants_sensors && !focus_mode {
            match &frame.amd {
                SensorFrame::Sample(_) => {}
                SensorFrame::Inactive if sensor_adapter.is_some() => {
                    theme::muted(ui, "Reconnecting Radeon sensors…");
                }
                state => {
                    theme::card(ui, |ui| {
                        ui.heading(if matches!(state, SensorFrame::Inactive) {
                            "Waiting for GPU sensor data"
                        } else {
                            "AMD GPU sensors unavailable"
                        });
                        theme::muted(
                            ui,
                            "Hardware sensors are available on supported AMD Radeon cards through the installed driver.",
                        );
                        if matches!(state, SensorFrame::Unavailable)
                            && ui.button("Retry sensor connection").clicked()
                        {
                            self.view.sensor_retry =
                                optimizer_windows::telemetry_pipe::boot_time().as_millis() as u64;
                        }
                    });
                }
            }
        }
        let total = frame.cpu_topology.processors.len();
        let cpu_detail = if total > frame.cpu_count {
            format!("{} of {total} CPU threads reporting", frame.cpu_count)
        } else if frame.cpu_count > 0 {
            format!("{} CPU threads", frame.cpu_count)
        } else {
            String::new()
        };
        let ram_detail = frame.memory.as_ref().and_then(memory_used).map_or_else(
            String::new,
            |(used, total)| {
                format!(
                    "{:.1} of {:.1} GiB used",
                    used as f64 / GIB,
                    total as f64 / GIB
                )
            },
        );
        let movement = Cell::new(None);
        if let Some(selection) = self.display.history.show(
            ui,
            self.range,
            charts::Layout {
                profile: self.view.profile,
                cards,
                stacked: monitor.as_ref().is_some_and(|layouts| layouts.stacked()),
                reorder: (compact && !focus_mode).then_some(&movement),
                cpu_detail: &cpu_detail,
                cpu_frame: Some(frame),
                ram_detail: &ram_detail,
                sensor_adapter,
                game_target: self.game.request().map(|request| request.target),
                baseline: sensor_adapter.and_then(|id| self.undervolt.baseline_for(id)),
                compact,
            },
        ) {
            self.selection = Some(selection);
        }
        if let Some(layouts) = &mut monitor
            && let Some(movement) = movement.get()
        {
            self.selection = None;
            layouts.reorder(movement);
            ui.ctx().request_repaint();
        }
        if compact {
            return;
        }
        let counters = frame.counters.as_ref();
        theme::card(ui, |ui| {
            theme::section(ui, "Hardware breakdown");
            if !Card::for_profile(self.view.profile).contains(&Card::CpuCores) {
                ui.collapsing(Card::CpuCores.title(), |ui| {
                    frame.show_cpu_cores(ui, &self.display.history, self.range);
                });
            }
            ui.collapsing("Disk latency by drive", |ui| {
                show_disks(ui, counters, frame.warming_up)
            });
            ui.collapsing("Network traffic by connection", |ui| {
                show_network(ui, frame.network.as_deref(), frame.warming_up);
            });
            ui.collapsing("GPU engines by device", |ui| {
                show_gpu(ui, frame.gpu.as_deref(), frame.warming_up)
            });
        });
    }
}

fn target_label(ui: &mut egui::Ui, kind: &str, name: &str) {
    theme::muted(ui, kind);
    ui.add(egui::Label::new(egui::RichText::new(name).strong()).truncate())
        .on_hover_text(name);
}

fn status(ui: &mut egui::Ui, warming_up: bool, unavailable: &str) {
    ui.label(if warming_up {
        "Waiting for a second sample…"
    } else {
        unavailable
    });
}

fn memory_used(memory: &PhysicalMemory) -> Option<(u64, u64)> {
    let total = memory.total_bytes;
    let used = total.checked_sub(memory.available_bytes)?;
    (total > 0).then_some((used, total))
}

fn disk_latency([latency, transfers]: [Option<f64>; 2]) -> Option<(f64, f64)> {
    let transfers = transfers.filter(|&rate| rate.is_finite() && rate > 0.0)?;
    let ms = latency? * 1_000.0;
    (ms.is_finite() && ms >= 0.0).then_some((ms, transfers))
}

fn disk_transfer_total(
    transfers: Option<&[CounterValue]>,
    disks: &BTreeMap<(&str, usize), [Option<f64>; 2]>,
) -> Option<f64> {
    let valid = |rate: &f64| rate.is_finite() && *rate >= 0.0;
    let total = system_counter(transfers?).filter(valid).filter(|&rate| {
        rate > 0.0
            || disks
                .values()
                .all(|rates| rates[1].is_none_or(|rate| rate == 0.0))
    });
    total.or_else(|| {
        if disks.is_empty() {
            return None;
        }
        disks
            .values()
            .try_fold(0.0, |sum, rates| Some(sum + rates[1].filter(valid)?))
            .filter(valid)
    })
}

pub(crate) fn interface_total(
    interfaces: Option<&[InterfaceRate]>,
    rate: impl Fn(&InterfaceRate) -> Option<f64>,
) -> Option<f64> {
    let (first, rest) = interfaces?.split_first()?;
    let total = rest.iter().try_fold(rate(first)?, |total, interface| {
        Some(total + rate(interface)?)
    })?;
    (total.is_finite() && total >= 0.0).then_some(total)
}

pub(crate) fn top_cpu(frame: &ProcessFrame) -> impl Iterator<Item = (&ProcessMetric, f64)> {
    frame
        .rows
        .iter()
        .filter_map(|process| {
            let cpu = process
                .cpu_percent
                .filter(|&value| (0.0..=100.0).contains(&value))?;
            Some((process, cpu))
        })
        .take(5)
}

fn logical_cpu(instance: &str) -> Option<CpuId> {
    let (group, cpu) = instance.split_once(',')?;
    let group = group.parse::<u16>().ok()?;
    let cpu = cpu.parse::<u8>().ok()?;
    (cpu < u64::BITS as u8).then_some((u32::from(group), u32::from(cpu)))
}

fn system_counter(values: &[CounterValue]) -> Option<f64> {
    values
        .iter()
        .find(|counter| counter.instance == "_Total")
        .map(|counter| counter.value)
}

fn cpu_busy(machine: Option<f64>, values: &[CounterValue]) -> (Option<f64>, Vec<(CpuId, f64)>) {
    let valid = |busy: &f64| (0.0..=100.0).contains(busy);
    let mut threads: Vec<_> = values
        .iter()
        .filter(|counter| valid(&counter.value))
        .filter_map(|counter| Some((logical_cpu(&counter.instance)?, counter.value)))
        .collect();
    threads.sort_by_key(|&(id, _)| id);
    threads.dedup_by_key(|(id, _)| *id);
    let total = machine
        .filter(valid)
        .or_else(|| system_counter(values).filter(valid))
        .or_else(|| {
            (!threads.is_empty())
                .then(|| threads.iter().map(|&(_, busy)| busy).sum::<f64>() / threads.len() as f64)
        });
    (total, threads)
}

fn thread_reading(readings: &[(CpuId, f64)], id: CpuId) -> Option<f64> {
    let index = readings.binary_search_by_key(&id, |&(id, _)| id).ok()?;
    Some(readings[index].1)
}

fn show_cpu(
    ui: &mut egui::Ui,
    readings: &[(CpuId, f64)],
    topology: &CpuTopology,
    warming_up: bool,
    history: &charts::History,
    range: charts::Range,
) {
    let cores = topology.cores();
    if cores.is_empty() {
        status(ui, warming_up, "CPU thread readings unavailable.");
        return;
    }
    theme::muted(
        ui,
        format!("Last {} s · CPU thread busy time · 0–100%", range.seconds()),
    );
    let spacing = ui.spacing().item_spacing.x;
    let columns = (((ui.available_width() + spacing) / (145.0 + spacing)) as usize).clamp(1, 4);
    let palette = theme::palette(ui.ctx());
    let charts = theme::chart_colors(theme::active_base(ui.ctx()));
    let thread_colors = [
        charts.cpu,
        charts.power,
        charts.memory,
        charts.gpu,
        charts.disk,
        charts.network,
    ];
    for row in cores.chunks(columns) {
        ui.columns(columns, |cells| {
            for (ui, core) in cells.iter_mut().zip(row) {
                theme::card_with_margin(ui, 6, |ui| {
                    let spacing = ui.spacing_mut();
                    spacing.item_spacing = egui::vec2(5.0, 4.0);
                    spacing.interact_size.y = 0.0;
                    ui.horizontal_wrapped(|ui| {
                        let mut title = egui::RichText::new(&core.title).small().strong();
                        if core.location.is_none() {
                            title = title.color(thread_colors[0]);
                        }
                        let heading = ui.label(title);
                        if let Some((group, index)) = core.location {
                            heading.on_hover_text(format!(
                                "Windows core index {index} · Group {group}"
                            ));
                        } else {
                            heading.on_hover_text("Physical core mapping unavailable");
                        }
                        if let Some(preference) = core.preference {
                            let color = if preference == "Preferred" {
                                palette.accent
                            } else {
                                palette.muted
                            };
                            ui.label(egui::RichText::new(preference).small().color(color))
                                .on_hover_text("Windows scheduling preference for this core.");
                        }
                    });
                    history.show_core_plot(ui, range, &core.threads, &thread_colors);
                    ui.horizontal_wrapped(|ui| {
                        for (&id, &color) in core.threads.iter().zip(thread_colors.iter().cycle()) {
                            let value =
                                thread_reading(readings, id).map(|busy| format!("{busy:.1}%"));
                            let readout = value.as_deref().unwrap_or("—");
                            let text = if core.location.is_some() {
                                format!("{} · {readout}", cpu_number(id))
                            } else {
                                readout.to_owned()
                            };
                            let label = ui.add(
                                egui::Label::new(egui::RichText::new(text).small().color(color))
                                    .extend(),
                            );
                            let status = value.as_deref().unwrap_or(if warming_up {
                                "Measuring…"
                            } else {
                                "Unavailable"
                            });
                            let full_label = || format!("{} · {status}", cpu_label(id));
                            label.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::WidgetType::Label,
                                    true,
                                    full_label(),
                                )
                            });
                            label.on_hover_ui(|ui| {
                                ui.strong(full_label());
                                ui.label(format!(
                                    "Windows group {} · Logical processor {}",
                                    id.0, id.1
                                ));
                                if let Some(info) =
                                    topology.processors.get(&id).and_then(Option::as_ref)
                                {
                                    ui.label(format!("Scheduling class {}", info.scheduling_class));
                                }
                            });
                        }
                    });
                });
            }
        });
    }
}

pub(crate) fn pairs<'a>(
    left: Option<&'a [CounterValue]>,
    right: Option<&'a [CounterValue]>,
) -> BTreeMap<(&'a str, usize), [Option<f64>; 2]> {
    let mut rows = BTreeMap::<_, [Option<f64>; 2]>::new();
    for (column, values) in [left, right].into_iter().enumerate() {
        let mut occurrences = BTreeMap::<&str, usize>::new();
        for counter in values
            .into_iter()
            .flatten()
            .filter(|value| value.instance != "_Total")
        {
            let name = counter.instance.as_str();
            let occurrence = occurrences.entry(name).or_default();
            rows.entry((name, *occurrence)).or_default()[column] = Some(counter.value);
            *occurrence += 1;
        }
    }
    rows
}

fn instance_label(name: &str, occurrence: usize) -> String {
    if occurrence == 0 {
        name.to_owned()
    } else {
        format!("{name} #{}", occurrence + 1)
    }
}

fn show_disks(ui: &mut egui::Ui, counters: Option<&CounterFrame>, warming_up: bool) {
    theme::muted(ui, "Average response time for each active drive.");
    let disks = pairs(
        counters.and_then(|frame| frame.disk_latency.as_deref()),
        counters.and_then(|frame| frame.disk_transfers.as_deref()),
    );
    if disks.is_empty() {
        status(ui, warming_up, "Physical disk counters unavailable.");
        return;
    }
    for ((name, ordinal), [latency, transfers]) in disks {
        let latency = if transfers == Some(0.0) {
            "No transfers".into()
        } else {
            disk_latency([latency, transfers]).map_or_else(
                || "Latency unavailable".into(),
                |(ms, _)| format!("{ms:.3} ms"),
            )
        };
        let transfers = transfers.map_or_else(
            || "Transfer rate unavailable".into(),
            |rate| format!("{rate:.1} transfers/s"),
        );
        ui.label(format!(
            "Disk {} · {latency} · {transfers}",
            instance_label(name, ordinal)
        ));
    }
}

fn show_network(ui: &mut egui::Ui, adapters: Option<&[InterfaceRate]>, warming_up: bool) {
    let Some(adapters) = adapters else {
        ui.label("Network interfaces unavailable.");
        return;
    };
    if adapters.is_empty() {
        ui.label("No connected interfaces with a usable IP address.");
        return;
    }
    let rate = |value: Option<f64>| {
        value.map_or_else(
            || {
                if warming_up {
                    "Measuring…"
                } else {
                    "Unavailable"
                }
                .into()
            },
            |value| format!("{:.1} KiB/s", value / 1024.0),
        )
    };
    for adapter in adapters {
        ui.strong(&adapter.name);
        ui.label(format!(
            "Receive {} · Send {}",
            rate(adapter.receive),
            rate(adapter.send)
        ));
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Engine<'a> {
    adapter: (u32, u32),
    physical: u32,
    index: u32,
    kind: &'a str,
}

fn gpu_engine(instance: &str) -> Option<Engine<'_>> {
    let (_, suffix) = instance.strip_prefix("pid_")?.split_once("_luid_")?;
    let (adapter, suffix) = gpu_instance(suffix)?;
    let (physical, suffix) = suffix.split_once("_eng_")?;
    let (index, kind) = suffix.split_once("_engtype_")?;
    Some(Engine {
        adapter,
        physical: physical.parse().ok()?,
        index: index.parse().ok()?,
        kind,
    })
}

fn gpu_instance(instance: &str) -> Option<((u32, u32), &str)> {
    let (luid, suffix) = instance.split_once("_phys_")?;
    let (high, low) = luid.split_once('_')?;
    let hex = |word: &str| u32::from_str_radix(word.strip_prefix("0x")?, 16).ok();
    Some(((hex(high)?, hex(low)?), suffix))
}

fn peak_vram(
    values: &[CounterValue],
    adapters: &BTreeMap<(u32, u32), Adapter>,
) -> Option<charts::VideoMemory> {
    let (id, node, used_bytes) = values
        .iter()
        .filter_map(|counter| {
            let (id, node) = gpu_instance(counter.instance.strip_prefix("luid_")?)?;
            let node = node.parse().ok()?;
            (counter.value.is_finite() && counter.value >= 0.0).then_some((id, node, counter.value))
        })
        .max_by(|left, right| left.2.total_cmp(&right.2))?;
    let adapter = adapters.get(&id);
    Some(charts::VideoMemory {
        adapter: gpu_name(id, adapter),
        node,
        used_gib: used_bytes / GIB,
        total_gib: adapter
            .filter(|adapter| adapter.dedicated_bytes > 0)
            .map(|adapter| adapter.dedicated_bytes as f64 / GIB),
    })
}

fn gpu_name((high, low): (u32, u32), adapter: Option<&Adapter>) -> String {
    adapter.map_or_else(
        || format!("Windows adapter {high:08X}:{low:08X}"),
        |adapter| adapter.name.clone(),
    )
}

fn engine_totals(values: &[CounterValue]) -> BTreeMap<Engine<'_>, f64> {
    let mut totals = BTreeMap::new();
    for counter in values {
        if let Some(engine) = gpu_engine(&counter.instance) {
            *totals.entry(engine).or_insert(0.0) += counter.value;
        }
    }
    totals
}

#[derive(Serialize, Deserialize)]
struct GpuAdapter {
    id: (u32, u32),
    name: String,
    busiest: f64,
    busiest_engine: String,
    three_d: Option<(f64, String)>,
    engines: Vec<String>,
}

fn group_gpu(
    values: &[CounterValue],
    inventory: &BTreeMap<(u32, u32), Adapter>,
) -> Vec<GpuAdapter> {
    let mut adapters = BTreeMap::new();
    for (engine, percent) in engine_totals(values) {
        if !percent.is_finite() {
            continue;
        }
        let percent = percent.clamp(0.0, 100.0);
        let adapter = adapters
            .entry(engine.adapter)
            .or_insert_with(|| GpuAdapter {
                id: engine.adapter,
                name: gpu_name(engine.adapter, inventory.get(&engine.adapter)),
                busiest: 0.0,
                busiest_engine: String::new(),
                three_d: None,
                engines: Vec::new(),
            });
        let label = format!(
            "Node {} · {} engine {}",
            engine.physical, engine.kind, engine.index
        );
        adapter.engines.push(format!("{label} · {percent:.1}%"));
        if engine.kind.eq_ignore_ascii_case("3D")
            && adapter
                .three_d
                .as_ref()
                .is_none_or(|(busy, _)| percent > *busy)
        {
            adapter.three_d = Some((percent, label.clone()));
        }
        if adapter.engines.len() == 1 || percent > adapter.busiest {
            adapter.busiest = percent;
            adapter.busiest_engine = label;
        }
    }
    adapters.into_values().collect()
}

fn show_gpu(ui: &mut egui::Ui, adapters: Option<&[GpuAdapter]>, warming_up: bool) {
    theme::muted(
        ui,
        "Each percentage shows activity on a GPU engine across all apps.",
    );
    let Some(adapters) = adapters else {
        status(ui, warming_up, "GPU engine counters unavailable.");
        return;
    };
    if adapters.is_empty() {
        ui.label("No GPU engine samples reported.");
        return;
    }
    for adapter in adapters {
        egui::CollapsingHeader::new(format!(
            "{} · {:.1}% activity",
            gpu_model(&adapter.name),
            adapter.busiest
        ))
        .id_salt(adapter.id)
        .show(ui, |ui| {
            for engine in &adapter.engines {
                ui.label(engine);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SAMPLE_INTERVAL;

    #[test]
    fn recording_preview_keeps_the_last_gpu_selection_through_a_profile_switch() {
        let mut builder = FrameBuilder::default();
        let mut reading = |amd| {
            builder.build(
                Duration::ZERO,
                OffsetDateTime::UNIX_EPOCH,
                Some(SAMPLE_INTERVAL),
                Measurements {
                    amd,
                    ..Default::default()
                },
            )
        };
        let radeon = AmdSample {
            id: 7,
            adapters: Arc::from([optimizer_windows::amd_sensors::Adapter {
                id: 7,
                name: "Fixture Radeon".into(),
            }]),
            sensors: optimizer_windows::amd_sensors::GpuSensors {
                voltage_mv: Some(700.0),
                ..Default::default()
            },
        };
        let available = reading(SensorFrame::Sample(vec![radeon.clone()]));
        let inactive = reading(SensorFrame::Inactive);
        let mut display = Display::default();
        let mut snapshot = Snapshot::default();
        snapshot.points = vec![available.point, inactive.point];
        snapshot.frame = Some(Arc::new(inactive.frame));
        snapshot.last_amd = Some(radeon);
        display.apply(&mut snapshot);
        let current = display.frame.as_ref().unwrap();
        assert!(matches!(current.amd, SensorFrame::Inactive));
        assert_eq!(display.last_amd.as_ref().unwrap().id, 7);
        display.apply(&mut Snapshot::default());
        assert_eq!(display.last_amd.as_ref().unwrap().id, 7);
    }

    #[test]
    fn cpu_tiles_outlast_missing_counters_and_preserve_measured_zero() {
        let topology = CpuTopology::new(BTreeMap::from([
            (
                (0, 0),
                LogicalProcessor {
                    core: 0,
                    scheduling_class: 8,
                },
            ),
            (
                (0, 1),
                LogicalProcessor {
                    core: 1,
                    scheduling_class: 6,
                },
            ),
            (
                (0, 4),
                LogicalProcessor {
                    core: 0,
                    scheduling_class: 8,
                },
            ),
            (
                (1, 0),
                LogicalProcessor {
                    core: 0,
                    scheduling_class: 0,
                },
            ),
        ]));
        let mut builder = FrameBuilder {
            cpu_topology: Arc::new(topology),
            ..FrameBuilder::default()
        };
        let at = Duration::ZERO;
        let mut sample = |elapsed, rows: Option<Vec<CounterValue>>| {
            builder.build(
                at,
                OffsetDateTime::UNIX_EPOCH,
                elapsed,
                Measurements {
                    counters: rows.map(|cpu| CounterFrame {
                        cpu: Some(cpu),
                        ..CounterFrame::default()
                    }),
                    ..Default::default()
                },
            )
        };
        let baseline = sample(None, None);
        let value = |instance: &str, value| CounterValue {
            instance: instance.into(),
            value,
        };
        let partial = sample(
            Some(SAMPLE_INTERVAL),
            Some(vec![
                value("1,_Total", 90.0),
                value("1,0", 20.0),
                value("0,0", 0.0),
                value("0,1", f64::NAN),
                value("1,0", 25.0),
                value("1,1", 40.0),
            ]),
        );
        let missing = sample(Some(SAMPLE_INTERVAL), None);

        let labels = |reading: &Reading| {
            let ctx = egui::Context::default();
            let mut history = charts::History::default();
            history.push(reading.point.clone());
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(360.0, 800.0),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    theme::card(ui, |ui| {
                        reading
                            .frame
                            .show_cpu_cores(ui, &history, charts::Range::Minute);
                    });
                });
            });
            let labels: Vec<_> = output
                .shapes
                .into_iter()
                .filter_map(|shape| {
                    if let egui::Shape::Text(text) = shape.shape {
                        assert!(text.visual_bounding_rect().right() <= 360.0);
                        Some((text.galley.text().to_owned(), text.pos.y))
                    } else {
                        None
                    }
                })
                .collect();
            let line = |label| {
                labels
                    .iter()
                    .find(|(text, _)| text == label)
                    .map(|(_, y)| *y)
            };
            if let Some(first) = line("0 · 100.0%") {
                assert_eq!(line("4 · 95.4%"), Some(first));
            }
            labels
                .into_iter()
                .map(|(label, _)| label)
                .collect::<Vec<_>>()
        };
        let warmup_labels = labels(&baseline);
        let partial_labels = labels(&partial);
        let missing_labels = labels(&missing);
        let cores = partial.frame.cpu_topology.cores();
        assert_eq!(cores[0].threads, [(0, 0), (0, 4)]);
        assert_eq!(cores[0].preference, Some("Preferred"));
        assert_eq!(cores[1].preference, Some("Next tier"));
        assert_eq!(cores[2].location, Some((1, 0)));
        assert_eq!(cores[3].location, None);
        assert!(baseline.point.thread_usage.is_empty());
        assert!(missing.point.thread_usage.is_empty());
        assert_eq!(
            partial.point.thread_usage,
            [((0, 0), 0), ((1, 0), 200), ((1, 1), 400)]
        );
        let complete = sample(
            Some(SAMPLE_INTERVAL),
            Some(vec![
                value("0,0", 100.0),
                value("0,4", 95.4),
                value("0,1", 0.0),
            ]),
        );
        let wire = serde_json::to_vec(&complete.point).unwrap();
        let decoded: charts::Point = serde_json::from_slice(&wire).unwrap();
        assert_eq!(
            decoded.thread_usage,
            [((0, 0), 1000), ((0, 1), 0), ((0, 4), 954)]
        );
        let complete_labels = labels(&complete);
        assert!(
            complete_labels
                .iter()
                .any(|label| label.ends_with("100.0%"))
        );
        assert!(complete_labels.iter().any(|label| label.ends_with("95.4%")));
        for labels in [&warmup_labels, &partial_labels, &missing_labels] {
            for cpu in [
                "Core 1",
                "Core 2",
                "Core 3",
                "0",
                "1",
                "4",
                "64",
                "Preferred",
                "Next tier",
            ] {
                assert!(
                    labels.iter().any(|label| label == cpu
                        || label
                            .strip_prefix(cpu)
                            .is_some_and(|value| value.starts_with(" · "))),
                    "missing {cpu}"
                );
            }
            assert!(!labels.iter().any(|label| label.contains("Group")));
        }
        assert_eq!(
            warmup_labels
                .iter()
                .filter(|label| label.ends_with('—'))
                .count(),
            4
        );
        assert_eq!(
            partial_labels
                .iter()
                .filter(|label| label.ends_with('—'))
                .count(),
            2
        );
        assert_eq!(
            missing_labels
                .iter()
                .filter(|label| label.ends_with('—'))
                .count(),
            5
        );
        assert!(partial_labels.iter().any(|label| label.ends_with(" 0.0%")));
        assert!(missing_labels.iter().any(|label| label == "CPU 65"));
        assert_eq!(partial.frame.cpu_count, 3);
        assert_eq!(partial.point.cpu, Some(20.0));
        assert_eq!(missing.point.cpu, None);
    }

    #[test]
    fn scheduling_preferences_keep_ties_and_rank_within_each_group() {
        let topology = CpuTopology::new(
            [
                ((0, 0), 6),
                ((0, 1), 6),
                ((0, 2), 5),
                ((0, 3), 0),
                ((1, 0), 10),
                ((1, 1), 8),
                ((2, 0), 0),
                ((2, 1), 0),
            ]
            .into_iter()
            .map(|((group, cpu), scheduling_class)| {
                (
                    (group, cpu),
                    LogicalProcessor {
                        core: cpu as u8,
                        scheduling_class,
                    },
                )
            })
            .collect(),
        );
        assert_eq!(
            topology.preferred_classes,
            BTreeMap::from([(0, [6, 5]), (1, [10, 8])])
        );
        assert!(
            CpuTopology::new(BTreeMap::new())
                .preferred_classes
                .is_empty()
        );
    }

    #[test]
    fn gpu_only_combines_processes_on_the_same_engine() {
        let value = |pid, physical, engine| CounterValue {
            instance: format!(
                "pid_{pid}_luid_0x00000000_0x00001234_phys_{physical}_eng_{engine}_engtype_3D"
            ),
            value: 12.5,
        };
        let values = [
            value(7, 0, 0),
            value(12, 0, 0),
            value(7, 0, 1),
            value(7, 1, 0),
        ];
        let totals: Vec<_> = engine_totals(&values).into_values().collect();
        assert_eq!(totals, [25.0, 12.5, 12.5]);
    }

    #[test]
    fn gaming_uses_3d_load_and_dedicated_memory_with_hardware_identity() {
        let value = |instance: &str, value| CounterValue {
            instance: instance.into(),
            value,
        };
        let counters = CounterFrame {
            cpu: Some(vec![value("0,0", 10.0), value("0,1", 95.0)]),
            disk_latency: Some(vec![
                value("0 C:", 0.030),
                value("1 D:", 0.008),
                value("2 E:", 0.77),
            ]),
            disk_transfers: Some(vec![
                value("0 C:", 8.0),
                value("1 D:", 2.0),
                value("2 E:", 0.0),
            ]),
            gpu_engines: Some(vec![
                value(
                    "pid_7_luid_0x00000000_0x00001234_phys_0_eng_3_engtype_3D",
                    21.0,
                ),
                value(
                    "pid_8_luid_0x00000000_0x00001234_phys_0_eng_3_engtype_3D",
                    19.0,
                ),
                value(
                    "pid_7_luid_0x00000000_0x00001234_phys_0_eng_4_engtype_Copy",
                    70.0,
                ),
            ]),
            gpu_memory: Some(vec![
                value("luid_0x00000000_0x00001234_phys_0", 4.0 * GIB),
                value("luid_0x00000000_0x00001235_phys_0", 0.0),
            ]),
        };
        let mut builder = FrameBuilder::default();
        builder.gpu_adapters.insert(
            (0, 0x1234),
            Adapter {
                name: "Fixture GPU".into(),
                dedicated_bytes: 16 * 1024 * 1024 * 1024,
            },
        );
        let reading = builder.build(
            Duration::ZERO,
            OffsetDateTime::UNIX_EPOCH,
            Some(SAMPLE_INTERVAL),
            Measurements {
                counters: Some(counters),
                ..Default::default()
            },
        );
        assert_eq!(reading.point.disk, Some(30.0));
        assert_eq!(
            reading.point.attribution.disk,
            Some(("Disk 0 C:".into(), 8.0))
        );
        assert_eq!(reading.frame.disk_transfers_per_second, Some(10.0));
        assert_eq!(reading.point.gpu, Some(70.0));
        assert_eq!(
            reading.point.attribution.gpu,
            Some(("Fixture GPU".into(), "Node 0 · Copy engine 4".into()))
        );
        assert_eq!(
            reading.point.gaming.gpu_3d,
            Some(("Fixture GPU".into(), "Node 0 · 3D engine 3".into(), 40.0))
        );
        assert_eq!(reading.point.gaming.cpu_peak, Some(((0, 1), 95.0)));
        assert_eq!(reading.point.cpu, Some(52.5));
        let vram = reading.point.gaming.vram.unwrap();
        assert_eq!(vram.adapter, "Fixture GPU");
        assert_eq!(vram.used_gib, 4.0);
        assert_eq!(vram.total_gib, Some(16.0));
    }

    #[test]
    fn system_cpu_total_is_independent_of_partial_thread_coverage() {
        let value = |instance: &str, value| CounterValue {
            instance: instance.into(),
            value,
        };
        let values = [value("0,0", 0.0), value("0,1", 80.0), value("_Total", 20.0)];
        let (total, threads) = cpu_busy(None, &values);
        assert_eq!(total, Some(20.0));
        assert_eq!(threads, [((0, 0), 0.0), ((0, 1), 80.0)]);
        assert_eq!(cpu_busy(Some(18.0), &values).0, Some(18.0));
        assert_eq!(cpu_busy(None, &values[..2]).0, Some(40.0));
        assert_eq!(cpu_busy(None, &values[2..]), (Some(20.0), vec![]));
        assert_eq!(cpu_busy(None, &[]), (None, vec![]));
    }

    #[test]
    fn disk_transfer_total_uses_windows_coverage_before_declaring_idle() {
        let value = |instance: &str, value| CounterValue {
            instance: instance.into(),
            value,
        };
        let mut builder = FrameBuilder::default();
        let mut observe = |system_total: Option<f64>| {
            let mut transfers = vec![value("0 C:", 0.0)];
            transfers.extend(system_total.map(|rate| value("_Total", rate)));
            builder
                .build(
                    Duration::ZERO,
                    OffsetDateTime::UNIX_EPOCH,
                    Some(SAMPLE_INTERVAL),
                    Measurements {
                        counters: Some(CounterFrame {
                            disk_latency: Some(vec![value("0 C:", 0.0), value("1 D:", 0.03)]),
                            disk_transfers: Some(transfers),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )
                .point
        };
        let active = observe(Some(125.0));
        assert_eq!(active.disk_transfers, Some(125.0));
        assert_eq!(active.disk, None);
        assert!(!active.disk_idle);
        let partial = observe(None);
        assert_eq!(partial.disk_transfers, None);
        assert!(!partial.disk_idle);
        let idle = observe(Some(0.0));
        assert_eq!(idle.disk_transfers, Some(0.0));
        assert!(idle.disk_idle);
        let conflicting = [value("0 C:", 125.0), value("_Total", 0.0)];
        assert_eq!(
            disk_transfer_total(Some(&conflicting), &pairs(None, Some(&conflicting))),
            Some(125.0)
        );
    }

    #[test]
    fn duplicate_counter_instance_names_keep_separate_measured_values() {
        let values = [
            CounterValue {
                instance: "Ethernet".into(),
                value: 0.0,
            },
            CounterValue {
                instance: "Ethernet".into(),
                value: 921.0,
            },
        ];
        let rows = pairs(Some(&values), None);
        assert_eq!(rows[&("Ethernet", 0)], [Some(0.0), None]);
        assert_eq!(rows[&("Ethernet", 1)], [Some(921.0), None]);
    }
}
