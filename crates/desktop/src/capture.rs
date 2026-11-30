use crate::{
    telemetry::{Reading, top_cpu},
    telemetry_labels::gpu_model,
    telemetry_profiles::Profile,
    telemetry_service::{CaptureAction, Snapshot},
};
use eframe::egui;
use optimizer_core::{
    capture::{Capture, Length, Process, Processes, RadeonReadings, Sample},
    timeline::ImageName,
};
use optimizer_windows::amd_sensors::{Adapter, GpuSensors};
use std::{sync::Arc, time::Duration};

#[derive(Default)]
pub struct Recorder {
    length: Length,
    pending: Option<CaptureAction>,
    waiting: bool,
    active: bool,
    recording_radeon_model: Option<String>,
    pub latest: Option<Arc<Capture>>,
    pub include_timeline: bool,
}

impl Recorder {
    pub fn active(&self) -> bool {
        self.active || self.waiting
    }

    pub fn take_action(&mut self) -> Option<CaptureAction> {
        self.pending.take()
    }

    pub fn update(&mut self, snapshot: Snapshot) {
        if snapshot.action_received {
            self.waiting = false;
        }
        if !self.waiting {
            self.active = snapshot.recording;
            self.recording_radeon_model = snapshot.recording_radeon_model;
        }
        if let Some(capture) = snapshot.capture {
            self.latest = Some(capture);
        }
    }

    pub fn disconnected(&mut self) {
        self.active = false;
        self.waiting = false;
        self.recording_radeon_model = None;
    }

    pub fn show_status(&mut self, ui: &mut egui::Ui) {
        if !self.active() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if self.waiting {
                ui.strong("Updating telemetry capture…");
            } else if let Some(model) = &self.recording_radeon_model {
                ui.strong(format!("Recording GPU Undervolt · {}", gpu_model(model)));
            } else {
                ui.strong("Recording telemetry");
            }
            if ui
                .add_enabled(!self.waiting, egui::Button::new("Stop recording"))
                .clicked()
            {
                self.pending = Some(CaptureAction::Stop);
                self.waiting = true;
                ui.ctx().request_repaint();
            }
        });
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        has_timeline: bool,
        profile: Profile,
        radeon: Option<&Adapter>,
    ) -> bool {
        ui.small("Recording continues while minimized or closed. Reopen the dashboard to review it while the pop-out is still open. Unsaved captures are held in memory.");
        ui.add_enabled_ui(!self.active(), |ui| {
            if !self.active() && profile == Profile::Undervolt {
                if let Some(adapter) = radeon {
                    ui.small(format!("GPU Undervolt records {} for the entire capture.", gpu_model(&adapter.name)));
                } else {
                    ui.small("Radeon selection unavailable. Wait for sensor discovery or retry the connection below.");
                }
            }
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("capture duration")
                    .selected_text(self.length.label())
                    .show_ui(ui, |ui| {
                        for length in Length::ALL {
                            ui.selectable_value(&mut self.length, length, length.label());
                        }
                    });
                if ui.add_enabled(profile != Profile::Undervolt || radeon.is_some(), egui::Button::new("Start recording")).clicked() {
                    self.pending = Some(CaptureAction::Start {
                        length: self.length,
                        radeon: radeon.map(|adapter| adapter.id),
                    });
                    self.waiting = true;
                    self.include_timeline = false;
                    ui.ctx().request_repaint();
                }
            });
        });
        let Some(latest) = &self.latest else {
            return false;
        };
        ui.strong(format!(
            "Last capture · {} · {} recorded intervals",
            latest.outcome.label(),
            latest.samples.len()
        ));
        if latest.samples.is_empty() {
            ui.label("No measurement interval completed.");
            return false;
        }
        ui.horizontal_wrapped(|ui| {
            for (label, value, unit) in latest.readings() {
                let value =
                    value.map_or_else(|| "Unavailable".into(), |value| format!("{value:.2}{unit}"));
                ui.small(format!("{label} · {value}"));
            }
        });
        if let Some(model) = &latest.radeon_model {
            ui.strong(format!("GPU Undervolt · {}", gpu_model(model)));
            ui.horizontal_wrapped(|ui| {
                for (label, value, unit) in latest.radeon_readings() {
                    let value = value
                        .map_or_else(|| "Unavailable".into(), |value| format!("{value:.2}{unit}"));
                    ui.small(format!("{label} · {value}"));
                }
            });
        }
        if has_timeline {
            ui.checkbox(
                &mut self.include_timeline,
                "Include the collected incident timeline",
            );
        }
        ui.button("Preview capture ZIP").clicked()
    }
}

pub(crate) fn measure(
    reading: &Reading,
    elapsed: Duration,
    interval: Duration,
    radeon: Option<GpuSensors>,
) -> Sample {
    let frame = &reading.frame;
    let point = &reading.point;
    let processes = frame.processes.as_ref().map(|frame| Processes {
        sampled: frame.sampled,
        unavailable: frame.unavailable,
        truncated: frame.truncated,
        top_cpu: top_cpu(frame)
            .map(|(process, cpu)| Process {
                image: ImageName::parse(&process.name),
                cpu_percent_of_machine: cpu,
                working_set_bytes: process.working_set_bytes,
            })
            .collect(),
    });
    Sample {
        observed_at: point.observed_at,
        elapsed_ms: elapsed.as_millis() as u64,
        interval_ms: interval.as_millis() as u64,
        logical_cpu_samples: frame.cpu_count,
        mean_logical_cpu_percent: point.cpu,
        available_physical_bytes: frame.memory.as_ref().map(|memory| memory.available_bytes),
        total_physical_bytes: frame.memory.as_ref().map(|memory| memory.total_bytes),
        disk_transfers_per_second: frame.disk_transfers_per_second,
        max_mean_disk_transfer_ms: point.disk,
        network_receive_bytes_per_second: frame.network_bytes_per_second[0],
        network_send_bytes_per_second: frame.network_bytes_per_second[1],
        busiest_gpu_engine_percent: point.gpu,
        processes,
        radeon: radeon.map(|sensors| RadeonReadings {
            utilization_percent: sensors.usage,
            core_clock_mhz: sensors.core_mhz,
            vram_clock_mhz: sensors.memory_mhz,
            core_voltage_mv: sensors.voltage_mv,
            temperature_c: sensors.temp_c,
            hotspot_temperature_c: sensors.hotspot_c,
            board_power_w: sensors.board_w,
            fan_speed_rpm: sensors.fan_rpm,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{FrameBuilder, Measurements};
    use optimizer_core::capture::{End, INTERVAL_MS};
    use time::OffsetDateTime;
    const INTERVAL: Duration = Duration::from_millis(INTERVAL_MS);
    use optimizer_windows::{
        network_telemetry::InterfaceRate,
        pdh_telemetry::{CounterFrame, CounterValue},
        process_telemetry::{ProcessFrame, ProcessMetric},
    };

    #[test]
    fn recorded_metrics_preserve_zero_and_remove_pid_paths_and_counter_instances() {
        let values = |name: &str, value| {
            Some(vec![CounterValue {
                instance: name.into(),
                value,
            }])
        };
        let frame = CounterFrame {
            cpu: values("0,0", 0.0),
            disk_latency: values("0 C:", 0.01),
            disk_transfers: values("0 C:", 5.0),
            gpu_engines: values(
                "pid_7_luid_0x00000000_0x00001234_phys_0_eng_3_engtype_3D",
                27.0,
            ),
            gpu_memory: None,
        };
        let network = [InterfaceRate {
            name: "Sensitive Interface".into(),
            receive: None,
            send: Some(0.0),
        }];
        let processes = ProcessFrame {
            sampled: 2,
            unavailable: 1,
            truncated: false,
            rows: vec![
                ProcessMetric {
                    pid: 987654,
                    name: "example.exe".into(),
                    cpu_percent: Some(1.0),
                    working_set_bytes: Some(4096),
                },
                ProcessMetric {
                    pid: 123456,
                    name: r"C:\Users\PrivateName\example.exe".into(),
                    cpu_percent: Some(0.0),
                    working_set_bytes: None,
                },
            ],
        };
        let now = OffsetDateTime::UNIX_EPOCH;
        let reading = FrameBuilder::default().build(
            Duration::ZERO,
            now,
            Some(INTERVAL),
            Measurements {
                counters: Some(frame),
                network: Some(Vec::from(network)),
                processes: Some(processes),
                ..Default::default()
            },
        );
        let sample = measure(&reading, INTERVAL, INTERVAL, None);
        assert_eq!(sample.mean_logical_cpu_percent, Some(0.0));
        assert_eq!(sample.disk_transfers_per_second, Some(5.0));
        assert_eq!(sample.max_mean_disk_transfer_ms, Some(10.0));
        assert_eq!(sample.busiest_gpu_engine_percent, Some(27.0));
        assert!(reading.point.attribution.disk.is_some());
        assert!(reading.point.attribution.gpu.is_some());
        assert_eq!(sample.network_receive_bytes_per_second, None);
        assert_eq!(sample.network_send_bytes_per_second, Some(0.0));
        let capture = Capture {
            started_at: now,
            finished_at: now + time::Duration::seconds(1),
            requested_seconds: 30,
            nominal_interval_ms: INTERVAL_MS,
            outcome: End::Stopped,
            radeon_model: None,
            samples: vec![sample],
        };
        let zip = optimizer_core::IncidentExport::from_capture(None, None, &capture).unwrap();
        let json = zip.telemetry.unwrap();
        assert!(!json.contains("radeon"));
        assert!(json.contains("example.exe"));
        assert!(!json.contains("987654"));
        assert!(!json.contains("PrivateName"));
        assert!(!json.contains("Sensitive Interface"));
        assert!(!json.contains("0 C:"));
        assert!(!json.contains("00001234"));
        assert!(!json.contains("3D engine"));
    }
}
