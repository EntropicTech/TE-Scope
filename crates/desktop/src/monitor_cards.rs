use crate::{
    telemetry_profiles::{Profile, Sensor as RadeonSensor},
    theme,
};
use eframe::egui;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Card {
    Cpu,
    BusyCpu,
    CpuCores,
    Ram,
    Gpu,
    Graphics,
    Vram,
    Disk,
    Network,
    Sensor(RadeonSensor),
    RamAvailable,
    DiskTransfers,
    NetworkReceive,
    NetworkSend,
    GameFps,
    GameFrameTime,
    GameLow,
}

pub struct Category {
    pub title: &'static str,
    pub cards: &'static [Card],
}

use Card::*;

pub const CATEGORIES: &[Category] = &[
    Category {
        title: "Gaming · frame pacing",
        cards: &[GameFps, GameFrameTime, GameLow],
    },
    Category {
        title: "CPU and memory",
        cards: &[Cpu, CpuCores, BusyCpu, Ram, RamAvailable],
    },
    Category {
        title: "Graphics · Windows",
        cards: &[Gpu, Graphics, Vram],
    },
    Category {
        title: "Graphics · AMD Radeon",
        cards: Card::for_profile(Profile::Undervolt),
    },
    Category {
        title: "Storage",
        cards: &[Disk, DiskTransfers],
    },
    Category {
        title: "Network",
        cards: &[Network, NetworkReceive, NetworkSend],
    },
];

impl Card {
    pub const fn for_profile(profile: Profile) -> &'static [Self] {
        match profile {
            Profile::Default => &[Cpu, CpuCores, Ram, Gpu, Disk, Network],
            Profile::Gaming => &[CpuCores, Graphics, Vram, Disk, Ram, Network],
            Profile::Undervolt => &[
                Sensor(RadeonSensor::CoreClock),
                Sensor(RadeonSensor::Voltage),
                Sensor(RadeonSensor::Hotspot),
                Sensor(RadeonSensor::BoardPower),
                Sensor(RadeonSensor::Load),
                Sensor(RadeonSensor::Edge),
                Sensor(RadeonSensor::MemoryClock),
                Sensor(RadeonSensor::Fan),
            ],
        }
    }

    pub const UNDERCLOCK: &'static [Self] = &[
        Sensor(RadeonSensor::CoreClock),
        Sensor(RadeonSensor::MemoryClock),
        Sensor(RadeonSensor::Load),
        Sensor(RadeonSensor::BoardPower),
        Sensor(RadeonSensor::Hotspot),
        Sensor(RadeonSensor::Fan),
    ];

    pub fn title(self) -> &'static str {
        match self {
            Cpu => "CPU usage",
            BusyCpu => "Busiest CPU thread",
            CpuCores => "CPU usage by core",
            Ram => "Memory used",
            RamAvailable => "Memory available",
            Gpu => "GPU activity",
            Graphics => "GPU 3D load",
            Vram => "GPU memory used",
            Disk => "Disk latency",
            DiskTransfers => "Disk transfers",
            Network => "Network traffic",
            NetworkReceive => "Network receive",
            NetworkSend => "Network send",
            GameFps => "Game FPS",
            GameFrameTime => "Game frame time",
            GameLow => "Game 1% low",
            Sensor(sensor) => sensor.title(),
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Cpu | BusyCpu | CpuCores | Ram | Gpu | Graphics => "%",
            Vram | RamAvailable => " GiB",
            Disk => " ms",
            DiskTransfers => " transfers/s",
            Network | NetworkReceive | NetworkSend => " KiB/s",
            GameFps | GameLow => " FPS",
            GameFrameTime => " ms",
            Sensor(sensor) => sensor.unit(),
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Cpu => "System-wide busy time, with an average of reported threads as a fallback.",
            BusyCpu => "Busy time of the most-used logical processor during this sample.",
            CpuCores => {
                "Current busy time for each hardware thread, grouped by physical core. Preferred and Next tier come from Windows scheduling classes."
            }
            Ram => "Share of usable physical memory currently in use.",
            RamAvailable => "Physical memory Windows can reuse immediately.",
            Gpu => "Busiest GPU engine across all apps, including graphics and video.",
            Graphics => "Busiest 3D engine across all apps.",
            Vram => "Dedicated memory used by the adapter reporting the most usage.",
            Disk => "Mean response time on the active drive with the highest latency.",
            DiskTransfers => "Read and write operations per second across physical drives.",
            Network => "Receive and send rates across monitored, connected interfaces.",
            NetworkReceive => "Incoming traffic across monitored, connected interfaces.",
            NetworkSend => "Outgoing traffic across monitored, connected interfaces.",
            GameFps => "Application presents per second on the selected game's busiest swap chain.",
            GameFrameTime => {
                "Mean interval between successful application presents over about one second."
            }
            GameLow => {
                "FPS equivalent of the mean slowest 1% of frame intervals over the last 30 seconds. Needs 100 intervals."
            }
            Sensor(sensor) => sensor.description(),
        }
    }

    pub fn provider(self) -> &'static str {
        match self {
            Ram | RamAvailable => "Windows memory API",
            Network | NetworkReceive | NetworkSend => "Windows interface counters",
            Sensor(_) => "AMD ADLX · supported Radeon only",
            GameFps | GameFrameTime | GameLow => "Windows ETW · DirectX presents",
            _ => "Windows performance counters",
        }
    }

    pub fn game(self) -> bool {
        matches!(self, GameFps | GameFrameTime | GameLow)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DragSurface {
    Monitor,
    Editor,
}

#[derive(Clone, Copy)]
struct DraggedCard(Card, DragSurface);

#[derive(Clone, Copy)]
pub struct CardMove {
    pub card: Card,
    pub target: Card,
    pub after: bool,
}

impl CardMove {
    pub fn apply(self, cards: &mut [Card]) -> bool {
        let (Some(from), Some(target)) = (
            cards.iter().position(|&card| card == self.card),
            cards.iter().position(|&card| card == self.target),
        ) else {
            return false;
        };
        let to = (target + usize::from(self.after)).saturating_sub(usize::from(from < target));
        if from == target || from == to {
            return false;
        }
        if from < to {
            cards[from..=to].rotate_left(1);
        } else {
            cards[to..=from].rotate_right(1);
        }
        true
    }
}

pub fn drag_grip(ui: &mut egui::Ui, card: Card, surface: DragSurface) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(14.0, 20.0), egui::Sense::drag());
    response.dnd_set_drag_payload(DraggedCard(card, surface));
    if response.rect.intersects(ui.clip_rect()) {
        let color = if response.hovered() || response.dragged() {
            theme::palette(ui.ctx()).accent
        } else {
            theme::palette(ui.ctx()).muted
        };
        for y in [-4.0, 0.0, 4.0] {
            for x in [-2.0, 2.0] {
                ui.painter()
                    .circle_filled(rect.center() + egui::vec2(x, y), 1.1, color);
            }
        }
    }
    response.on_hover_text(format!("Drag to move {}", card.title()));
}

pub fn card_drop(
    ui: &egui::Ui,
    rect: egui::Rect,
    target: Card,
    surface: DragSurface,
    horizontal: bool,
) -> Option<CardMove> {
    let payload = egui::DragAndDrop::payload::<DraggedCard>(ui.ctx())?;
    let DraggedCard(card, origin) = *payload;
    if origin != surface || card == target {
        return None;
    }
    let pointer = ui.input(|i| i.pointer.interact_pos())?;
    if !rect.intersect(ui.clip_rect()).contains(pointer) {
        return None;
    }
    let after = if horizontal {
        pointer.x > rect.center().x
    } else {
        pointer.y > rect.center().y
    };
    let stroke = egui::Stroke::new(2.0_f32, theme::palette(ui.ctx()).accent);
    if horizontal {
        let x = if after { rect.right() } else { rect.left() };
        ui.painter().vline(x, rect.y_range(), stroke);
    } else {
        let y = if after { rect.bottom() } else { rect.top() };
        ui.painter().hline(rect.x_range(), y, stroke);
    }
    if ui.input(|i| i.pointer.button_released(egui::PointerButton::Primary)) {
        egui::DragAndDrop::take_payload::<DraggedCard>(ui.ctx());
        Some(CardMove {
            card,
            target,
            after,
        })
    } else {
        None
    }
}

pub fn scroll_during_drag(ui: &egui::Ui, surface: DragSurface) {
    let Some(payload) = egui::DragAndDrop::payload::<DraggedCard>(ui.ctx()) else {
        return;
    };
    let pointer = ui.input(|input| {
        input
            .pointer
            .primary_down()
            .then(|| input.pointer.interact_pos())
            .flatten()
    });
    let clip = ui.clip_rect();
    let Some(pointer) = pointer.filter(|point| payload.1 == surface && clip.contains(*point))
    else {
        return;
    };
    let top = (24.0 - (pointer.y - clip.top())).max(0.0);
    let bottom = (24.0 - (clip.bottom() - pointer.y)).max(0.0);
    if top > 0.0 || bottom > 0.0 {
        ui.scroll_with_delta(egui::vec2(0.0, (top - bottom) * 0.55));
        ui.ctx().request_repaint();
    }
}
