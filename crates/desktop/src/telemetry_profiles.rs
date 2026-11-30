use crate::{telemetry_labels::gpu_model, theme};
use eframe::egui::{self, Ui};
use optimizer_windows::amd_sensors::{GpuSensors, Sample};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Profile {
    #[default]
    Default,
    Gaming,
    Undervolt,
}

impl Profile {
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Gaming => "Gaming",
            Self::Undervolt => "GPU Undervolt",
        }
    }

    pub fn index(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::Gaming => 1,
            Self::Undervolt => 2,
        }
    }

    pub fn from_index(index: u32) -> Self {
        match index {
            1 => Self::Gaming,
            2 => Self::Undervolt,
            _ => Self::Default,
        }
    }

    pub fn pick(&mut self, ui: &mut Ui, always_on_top: &mut bool) -> bool {
        let before = *self;
        ui.horizontal_wrapped(|ui| {
            for profile in [Self::Default, Self::Gaming, Self::Undervolt] {
                let response = ui.selectable_value(self, profile, profile.label());
                if let Some(description) = profile.description() {
                    response.on_hover_text(description);
                }
            }
            pin_window(ui, always_on_top, "Keep dashboard on top");
        });
        if let Some(description) = self.description() {
            theme::muted(ui, description);
        }
        *self != before
    }

    fn description(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Gaming => {
                Some("Readings include all apps. Peaks cover the selected chart range.")
            }
            Self::Undervolt => Some("Compare readings under the same scene or benchmark load."),
        }
    }
}

pub fn pin_window(ui: &mut Ui, pinned: &mut bool, label: &str) -> bool {
    let changed = ui.checkbox(pinned, label).changed();
    if changed {
        let level = if *pinned {
            egui::WindowLevel::AlwaysOnTop
        } else {
            egui::WindowLevel::Normal
        };
        ui.ctx()
            .send_viewport_cmd(egui::ViewportCommand::WindowLevel(level));
    }
    changed
}

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Request {
    pub profile: Profile,
    pub amd_adapter: Option<i32>,
    pub sensor_retry: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor: Option<OptionalMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<GameRequest>,
}

impl Request {
    pub fn requested_game(self) -> Option<GameRequest> {
        self.game
            .filter(|_| self.monitor.is_some_and(|metrics| metrics.game))
    }

    pub fn wants_radeon(self) -> bool {
        self.monitor
            .map_or(self.profile == Profile::Undervolt, |metrics| metrics.radeon)
    }

    pub fn wants_vram(self) -> bool {
        self.monitor
            .map_or(self.profile == Profile::Gaming, |metrics| metrics.vram)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct OptionalMetrics {
    pub vram: bool,
    pub radeon: bool,
    pub game: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct GameRequest {
    pub target: optimizer_windows::game_frames::Target,
    pub attempt: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensor {
    CoreClock,
    Voltage,
    BoardPower,
    Edge,
    Hotspot,
    MemoryClock,
    Load,
    Fan,
}

impl Sensor {
    pub fn axis_step(self) -> f64 {
        match self {
            Self::CoreClock | Self::MemoryClock | Self::Fan => 100.0,
            Self::Voltage => 25.0,
            Self::BoardPower | Self::Edge | Self::Hotspot => 5.0,
            Self::Load => 1.0,
        }
    }

    pub fn precision(self) -> usize {
        match self {
            Self::CoreClock | Self::MemoryClock | Self::Fan | Self::Voltage => 0,
            _ => 1,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::CoreClock => "GPU core clock",
            Self::Voltage => "GPU core voltage",
            Self::BoardPower => "Board power",
            Self::Edge => "GPU temperature",
            Self::Hotspot => "Hotspot temperature",
            Self::MemoryClock => "GPU memory clock",
            Self::Load => "GPU load",
            Self::Fan => "Fan speed",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Self::CoreClock | Self::MemoryClock => " MHz",
            Self::Voltage => " mV",
            Self::BoardPower => " W",
            Self::Edge | Self::Hotspot => " °C",
            Self::Load => "%",
            Self::Fan => " RPM",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::CoreClock => "Current graphics core clock on the selected Radeon.",
            Self::Voltage => "Reported graphics core voltage on the selected Radeon.",
            Self::BoardPower => "Total board power reported by the selected Radeon.",
            Self::Edge => "GPU temperature reported by the selected Radeon.",
            Self::Hotspot => "Hotspot temperature reported by the selected Radeon.",
            Self::MemoryClock => "Video memory clock reported by the selected Radeon.",
            Self::Load => "GPU usage reported by the selected Radeon.",
            Self::Fan => "Fan speed reported by the selected Radeon. Zero can mean fan stop.",
        }
    }

    pub fn value(self, sensors: GpuSensors) -> Option<f64> {
        match self {
            Self::CoreClock => sensors.core_mhz,
            Self::Voltage => sensors.voltage_mv,
            Self::BoardPower => sensors.board_w,
            Self::Edge => sensors.temp_c,
            Self::Hotspot => sensors.hotspot_c,
            Self::MemoryClock => sensors.memory_mhz,
            Self::Load => sensors.usage,
            Self::Fan => sensors.fan_rpm,
        }
    }
}

#[derive(Default)]
pub struct Undervolt {
    baseline: Option<(i32, GpuSensors)>,
}

impl Undervolt {
    pub fn show(
        &mut self,
        ui: &mut Ui,
        selected: &mut Option<i32>,
        sample: &Sample,
        current: bool,
    ) {
        if selected.is_some_and(|id| !sample.adapters.iter().any(|adapter| adapter.id == id)) {
            *selected = None;
        }
        let id = selected.unwrap_or_else(|| {
            sample
                .adapters
                .first()
                .map_or(sample.id, |adapter| adapter.id)
        });
        let name = sample
            .adapters
            .iter()
            .find(|adapter| adapter.id == id)
            .map_or("Select GPU", |adapter| adapter.name.as_str());
        ui.horizontal_wrapped(|ui| {
            ui.label("AMD GPU");
            egui::ComboBox::from_id_salt("undervolt-gpu")
                .selected_text(gpu_model(name))
                .show_ui(ui, |ui| {
                    for adapter in sample.adapters.iter() {
                        ui.selectable_value(selected, Some(adapter.id), gpu_model(&adapter.name))
                            .on_hover_text(&adapter.name);
                    }
                });
            let comparable = current
                && selected.unwrap_or(id) == sample.id
                && sample.sensors.usage.is_some()
                && sample.sensors.core_mhz.is_some();
            if ui
                .add_enabled(comparable, egui::Button::new("Pin baseline"))
                .on_hover_text("Compare live readings with this sample.")
                .clicked()
            {
                self.baseline = Some((sample.id, sample.sensors));
            }
            if self.baseline.is_some() && ui.button("Clear baseline").clicked() {
                self.baseline = None;
            }
        });
        if let Some(baseline) = self.baseline_for(id) {
            let load = baseline.usage.unwrap_or_default();
            theme::muted(
                ui,
                format!("Pinned at {load:.1}% GPU load. Chart deltas compare with this sample."),
            );
        }
    }

    pub fn baseline_for(&self, id: i32) -> Option<GpuSensors> {
        self.baseline
            .filter(|&(adapter, _)| id == adapter)
            .map(|(_, sensors)| sensors)
    }
}
