use crate::timeline::ImageName;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const INTERVAL_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum Length {
    ThirtySeconds,
    #[default]
    OneMinute,
    TwoMinutes,
}

impl Length {
    pub const ALL: [Self; 3] = [Self::ThirtySeconds, Self::OneMinute, Self::TwoMinutes];

    pub const fn seconds(self) -> u64 {
        match self {
            Self::ThirtySeconds => 30,
            Self::OneMinute => 60,
            Self::TwoMinutes => 120,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ThirtySeconds => "30 seconds",
            Self::OneMinute => "1 minute",
            Self::TwoMinutes => "2 minutes",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Completed,
    Stopped,
}

impl End {
    pub fn label(self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::Stopped => "Stopped early",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Capture {
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub requested_seconds: u64,
    pub nominal_interval_ms: u64,
    pub outcome: End,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radeon_model: Option<String>,
    pub samples: Vec<Sample>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Sample {
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    pub elapsed_ms: u64,
    pub interval_ms: u64,
    /// Number of valid individual logical processor readings in this interval.
    pub logical_cpu_samples: usize,
    /// System CPU busy time, with the mean of valid thread readings as a fallback.
    pub mean_logical_cpu_percent: Option<f64>,
    pub available_physical_bytes: Option<u64>,
    pub total_physical_bytes: Option<u64>,
    pub disk_transfers_per_second: Option<f64>,
    pub max_mean_disk_transfer_ms: Option<f64>,
    pub network_receive_bytes_per_second: Option<f64>,
    pub network_send_bytes_per_second: Option<f64>,
    pub busiest_gpu_engine_percent: Option<f64>,
    pub processes: Option<Processes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radeon: Option<RadeonReadings>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RadeonReadings {
    pub utilization_percent: Option<f64>,
    pub core_clock_mhz: Option<f64>,
    pub vram_clock_mhz: Option<f64>,
    pub core_voltage_mv: Option<f64>,
    pub temperature_c: Option<f64>,
    pub hotspot_temperature_c: Option<f64>,
    pub board_power_w: Option<f64>,
    pub fan_speed_rpm: Option<f64>,
}

pub fn radeon_model_label(name: &str) -> Option<&str> {
    let name = name.trim();
    (!name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || " -+().™®".contains(ch)))
    .then_some(name)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Processes {
    pub sampled: usize,
    pub unavailable: usize,
    pub truncated: bool,
    pub top_cpu: Vec<Process>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Process {
    #[serde(deserialize_with = "read_image_name")]
    pub image: Option<ImageName>,
    pub cpu_percent_of_machine: f64,
    pub working_set_bytes: Option<u64>,
}

fn read_image_name<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> Result<Option<ImageName>, D::Error> {
    Ok(Option::<String>::deserialize(reader)?
        .as_deref()
        .and_then(ImageName::parse))
}

impl Capture {
    pub fn readings(&self) -> [(&'static str, Option<f64>, &'static str); 4] {
        let peak = |read: fn(&Sample) -> Option<f64>| {
            self.samples.iter().filter_map(read).max_by(f64::total_cmp)
        };
        [
            (
                "Peak mean CPU busy",
                peak(|sample| sample.mean_logical_cpu_percent),
                "%",
            ),
            (
                "Lowest available RAM",
                self.samples
                    .iter()
                    .filter_map(|sample| sample.available_physical_bytes)
                    .min()
                    .map(|bytes| bytes as f64 / 1_073_741_824.0),
                " GiB",
            ),
            (
                "Peak mean disk latency",
                peak(|sample| sample.max_mean_disk_transfer_ms),
                " ms",
            ),
            (
                "Peak busiest GPU engine",
                peak(|sample| sample.busiest_gpu_engine_percent),
                "%",
            ),
        ]
    }

    pub fn text(&self) -> Result<String, time::error::Format> {
        let start = self.started_at.format(&Rfc3339)?;
        let finish = self.finished_at.format(&Rfc3339)?;
        let mut text = format!(
            "## Telemetry capture\n\n{} · {start} to {finish} (UTC) · {} recorded intervals.\n\n",
            self.outcome.label(),
            self.samples.len()
        );
        for (label, reading, unit) in self.readings() {
            let value =
                reading.map_or_else(|| "Unavailable".into(), |value| format!("{value:.2}{unit}"));
            text.push_str(&format!("- {label} · {value}\n"));
        }
        if let Some(model) = &self.radeon_model {
            text.push_str(&format!("\n### GPU Undervolt · {model}\n\n"));
            for (label, reading, unit) in self.radeon_readings() {
                let value = reading
                    .map_or_else(|| "Unavailable".into(), |value| format!("{value:.2}{unit}"));
                text.push_str(&format!("- {label} · {value}\n"));
            }
            text.push_str("\nRadeon readings come from AMD ADLX. The means include all available samples, including idle readings.\n");
        }
        text.push_str("\nUse telemetry.json to compare sampled intervals. Observation times mark the end of collection. Each provider measures rates over its own sampling interval. Disk latency is the highest per-disk mean among reporting disks with transfers. Network totals sum monitored interfaces. A physical link and its tunnel can report overlapping traffic. Missing readings are null.\n");
        Ok(text)
    }

    pub fn radeon_readings(&self) -> [(&'static str, Option<f64>, &'static str); 3] {
        let readings = || {
            self.samples
                .iter()
                .filter_map(|sample| sample.radeon.as_ref())
        };
        let mean = |read: fn(&RadeonReadings) -> Option<f64>| {
            let (total, count) = readings()
                .filter_map(read)
                .fold((0.0, 0), |(total, count), value| (total + value, count + 1));
            (count > 0).then(|| total / f64::from(count))
        };
        [
            (
                "Peak hotspot temperature",
                readings()
                    .filter_map(|reading| reading.hotspot_temperature_c)
                    .max_by(f64::total_cmp),
                " °C",
            ),
            (
                "Mean board power",
                mean(|reading| reading.board_power_w),
                " W",
            ),
            (
                "Mean core clock",
                mean(|reading| reading.core_clock_mhz),
                " MHz",
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        IncidentExport, ScanRecord,
        timeline::{Timeline, Window},
    };
    use std::{fs::File, io::Read};
    use time::Duration;

    #[test]
    fn combined_capture_archive_matches_preview() {
        let start = OffsetDateTime::UNIX_EPOCH;
        let finish = start + Duration::seconds(1);
        let timeline = Timeline::new(Window::new(start, finish).unwrap(), None, vec![], vec![]);
        let capture = Capture {
            started_at: start,
            finished_at: finish,
            requested_seconds: 30,
            nominal_interval_ms: INTERVAL_MS,
            outcome: End::Stopped,
            radeon_model: Some("Fixture Radeon".into()),
            samples: vec![Sample {
                observed_at: finish,
                elapsed_ms: 1_000,
                interval_ms: 1_000,
                logical_cpu_samples: 0,
                mean_logical_cpu_percent: None,
                available_physical_bytes: None,
                total_physical_bytes: None,
                disk_transfers_per_second: None,
                max_mean_disk_transfer_ms: None,
                network_receive_bytes_per_second: None,
                network_send_bytes_per_second: None,
                busiest_gpu_engine_percent: None,
                processes: None,
                radeon: Some(RadeonReadings {
                    board_power_w: Some(0.0),
                    core_clock_mhz: Some(2_400.0),
                    ..Default::default()
                }),
            }],
        };
        let scan = ScanRecord::started();
        let export = IncidentExport::from_capture(Some(&scan), Some(&timeline), &capture).unwrap();
        assert!(export.summary.contains("GPU Undervolt · Fixture Radeon"));
        assert!(export.summary.contains("Mean board power · 0.00 W"));
        assert!(
            export
                .summary
                .contains("Peak hotspot temperature · Unavailable")
        );
        assert!(export.manifest.contains("AMD ADLX"));
        let saved_capture: Capture =
            serde_json::from_str(export.telemetry.as_deref().unwrap()).unwrap();
        let sensors = saved_capture.samples[0].radeon.as_ref().unwrap();
        assert_eq!(sensors.board_power_w, Some(0.0));
        assert_eq!(sensors.core_clock_mhz, Some(2_400.0));
        assert_eq!(sensors.hotspot_temperature_c, None);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("incident.zip");
        export.save_new(&path).unwrap();
        let run = crate::radeon_compare::Run::read_zip(&path).unwrap();
        assert_eq!(run.model, "Fixture Radeon");
        assert_eq!(
            run.reading(crate::radeon_compare::Metric::BoardPower).value,
            Some(0.0)
        );
        let mut zip = zip::ZipArchive::new(File::open(path).unwrap()).unwrap();
        assert_eq!(zip.len(), 5);
        for (name, expected) in [
            ("telemetry.json", export.telemetry.as_deref().unwrap()),
            ("timeline.json", export.timeline.as_deref().unwrap()),
            ("scan.jsonl", export.evidence.as_str()),
            ("summary.md", export.summary.as_str()),
            ("manifest.json", export.manifest.as_str()),
        ] {
            let mut saved = String::new();
            zip.by_name(name)
                .unwrap()
                .read_to_string(&mut saved)
                .unwrap();
            assert_eq!(saved, expected);
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&export.manifest).unwrap()["schema_version"],
            9
        );
    }
}
