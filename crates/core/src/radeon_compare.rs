use crate::capture::{End, INTERVAL_MS, Length, RadeonReadings, radeon_model_label};
use serde::{Deserialize, Deserializer, de};
use std::{
    fmt,
    fs::File,
    io::{self, Cursor, Read},
    path::Path,
};
use time::{OffsetDateTime, UtcOffset};
use zip::ZipArchive;

const MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TELEMETRY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_INTERVALS: usize = (Length::TwoMinutes.seconds() * 1_000 / INTERVAL_MS) as usize;

#[derive(Clone, Copy)]
pub enum Metric {
    Load,
    BoardPower,
    Hotspot,
    Temperature,
    CoreClock,
    Voltage,
    VramClock,
    Fan,
}

impl Metric {
    pub const ALL: [Self; 8] = [
        Self::Load,
        Self::BoardPower,
        Self::Hotspot,
        Self::Temperature,
        Self::CoreClock,
        Self::Voltage,
        Self::VramClock,
        Self::Fan,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Load => "Mean GPU load",
            Self::BoardPower => "Mean board power",
            Self::Hotspot => "Peak hotspot temperature",
            Self::Temperature => "Peak GPU temperature",
            Self::CoreClock => "Mean core clock",
            Self::Voltage => "Mean core voltage",
            Self::VramClock => "Mean VRAM clock",
            Self::Fan => "Mean fan speed",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Self::Load => "%",
            Self::BoardPower => " W",
            Self::Hotspot | Self::Temperature => " °C",
            Self::CoreClock | Self::VramClock => " MHz",
            Self::Voltage => " mV",
            Self::Fan => " RPM",
        }
    }

    pub fn change_unit(self) -> &'static str {
        match self {
            Self::Load => " pp",
            _ => self.unit(),
        }
    }

    fn value(self, sensors: &RadeonReadings) -> Option<f64> {
        let value = match self {
            Self::Load => {
                return sensors
                    .utilization_percent
                    .filter(|v| (0.0..=100.0).contains(v));
            }
            Self::BoardPower => sensors.board_power_w,
            Self::Hotspot => sensors.hotspot_temperature_c,
            Self::Temperature => sensors.temperature_c,
            Self::CoreClock => sensors.core_clock_mhz,
            Self::Voltage => sensors.core_voltage_mv,
            Self::VramClock => sensors.vram_clock_mhz,
            Self::Fan => sensors.fan_speed_rpm,
        }?;
        // Limit the magnitude of untrusted numbers to a range that the hardware counters
        // can report or exceed only on malformed input. This also bounds the sum and delta.
        let minimum = if self.is_temperature() { -273.15 } else { 0.0 };
        (minimum..=f64::from(i32::MAX))
            .contains(&value)
            .then_some(value)
    }

    fn is_temperature(self) -> bool {
        matches!(self, Self::Hotspot | Self::Temperature)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Reading {
    pub value: Option<f64>,
    pub reported: usize,
}

impl Reading {
    pub fn change_from(self, baseline: Self) -> Option<f64> {
        Some(self.value? - baseline.value?)
    }
}

#[derive(Debug)]
pub struct Run {
    pub model: String,
    pub started_at: OffsetDateTime,
    pub outcome: End,
    pub intervals: usize,
    pub load_range: Option<(f64, f64)>,
    readings: [Reading; Metric::ALL.len()],
}

impl Run {
    pub fn read_zip(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_ARCHIVE_BYTES {
            return Err(invalid("Choose an optimizer ZIP of 16 MiB or less."));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_ARCHIVE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
            return Err(invalid("Choose an optimizer ZIP of 16 MiB or less."));
        }
        let mut archive = ZipArchive::new(Cursor::new(bytes))
            .map_err(|_| invalid("The selected file is not a readable ZIP."))?;
        let telemetry = archive.by_name("telemetry.json").map_err(|error| {
            if matches!(error, zip::result::ZipError::FileNotFound) {
                invalid("The ZIP does not contain telemetry.json.")
            } else {
                invalid("Could not open telemetry.json in this ZIP.")
            }
        })?;
        if !telemetry.is_file() || telemetry.size() > MAX_TELEMETRY_BYTES {
            return Err(invalid("Expected a telemetry.json file of 2 MiB or less."));
        }
        let mut contents = Vec::with_capacity(telemetry.size() as usize);
        telemetry
            .take(MAX_TELEMETRY_BYTES + 1)
            .read_to_end(&mut contents)
            .map_err(|_| invalid("Could not read telemetry.json in this ZIP."))?;
        if contents.len() as u64 > MAX_TELEMETRY_BYTES {
            return Err(invalid("Expected a telemetry.json file of 2 MiB or less."));
        }
        let capture: SavedCapture = serde_json::from_slice(&contents).map_err(|_| {
            invalid("The recorded telemetry is malformed or exceeds 120 intervals.")
        })?;
        let model = capture
            .radeon_model
            .as_deref()
            .ok_or_else(|| invalid("The ZIP does not contain a GPU Undervolt recording."))?;
        let model = radeon_model_label(model)
            .ok_or_else(|| invalid("The recording has an invalid Radeon model label."))?;
        if capture.samples.is_empty() {
            return Err(invalid("The recording has no sampled intervals."));
        }
        let started_at = capture
            .started_at
            .checked_to_offset(UtcOffset::UTC)
            .ok_or_else(|| invalid("The recording has an invalid start time."))?;

        let readings = Metric::ALL.map(|metric| {
            let mut reported = 0;
            let mut total = 0.0;
            let mut peak = f64::NEG_INFINITY;
            for value in capture.values(metric) {
                reported += 1;
                total += value;
                peak = peak.max(value);
            }
            let value = (reported > 0).then(|| {
                if metric.is_temperature() {
                    peak
                } else {
                    total / reported as f64
                }
            });
            Reading { value, reported }
        });
        let load_range = capture.values(Metric::Load).fold(None, |range, load| {
            Some(range.map_or((load, load), |(min, max): (f64, f64)| {
                (min.min(load), max.max(load))
            }))
        });
        Ok(Self {
            model: model.into(),
            started_at,
            outcome: capture.outcome,
            intervals: capture.samples.len(),
            load_range,
            readings,
        })
    }

    pub fn reading(&self, metric: Metric) -> Reading {
        self.readings[metric as usize]
    }
}

#[derive(Deserialize)]
struct SavedCapture {
    #[serde(with = "time::serde::rfc3339")]
    started_at: OffsetDateTime,
    outcome: End,
    radeon_model: Option<String>,
    #[serde(deserialize_with = "read_intervals")]
    samples: Vec<SavedInterval>,
}

impl SavedCapture {
    fn values(&self, metric: Metric) -> impl Iterator<Item = f64> + '_ {
        self.samples
            .iter()
            .filter_map(move |sample| metric.value(sample.radeon.as_ref()?))
    }
}

#[derive(Deserialize)]
struct SavedInterval {
    radeon: Option<RadeonReadings>,
}

fn read_intervals<'de, D: Deserializer<'de>>(decoder: D) -> Result<Vec<SavedInterval>, D::Error> {
    struct Intervals;

    impl<'de> de::Visitor<'de> for Intervals {
        type Value = Vec<SavedInterval>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "up to {MAX_INTERVALS} sampled intervals")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
            let mut samples = Vec::new();
            while let Some(sample) = source.next_element()? {
                if samples.len() == MAX_INTERVALS {
                    return Err(de::Error::invalid_length(MAX_INTERVALS + 1, &self));
                }
                samples.push(sample);
            }
            Ok(samples)
        }
    }

    decoder.deserialize_seq(Intervals)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::io::Write;

    fn archive(name: &str, contents: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut zip = zip::ZipWriter::new(file.as_file_mut());
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(contents).unwrap();
        zip.finish().unwrap();
        file
    }

    fn capture(samples: &[Value]) -> Value {
        json!({
            "radeon_model": "Fixture Radeon",
            "started_at": "2026-01-01T11:00:00-05:00",
            "outcome": "completed",
            "samples": samples,
        })
    }

    #[test]
    fn deltas_use_only_available_values_and_keep_measured_zeros() {
        let baseline = capture(&[
            json!({"radeon": {"utilization_percent": 80, "board_power_w": 200, "hotspot_temperature_c": 75, "fan_speed_rpm": 0}}),
            json!({"radeon": {"utilization_percent": 100, "board_power_w": 240, "hotspot_temperature_c": 80}}),
            json!({"radeon": null}),
        ]);
        let tuned = capture(&[
            json!({"radeon": {"utilization_percent": 84, "board_power_w": 150, "hotspot_temperature_c": 77}}),
            json!({"radeon": {"utilization_percent": 102, "board_power_w": 170}}),
        ]);
        let baseline = archive("telemetry.json", &serde_json::to_vec(&baseline).unwrap());
        let tuned = archive("telemetry.json", &serde_json::to_vec(&tuned).unwrap());
        let baseline = Run::read_zip(baseline.path()).unwrap();
        let tuned = Run::read_zip(tuned.path()).unwrap();
        let change = |metric| tuned.reading(metric).change_from(baseline.reading(metric));

        assert_eq!(baseline.started_at.hour(), 16);
        assert_eq!(baseline.intervals, 3);
        assert_eq!(baseline.load_range, Some((80.0, 100.0)));
        assert_eq!(tuned.reading(Metric::Load).reported, 1);
        assert_eq!(change(Metric::Load), Some(-6.0));
        assert_eq!(change(Metric::BoardPower), Some(-60.0));
        assert_eq!(change(Metric::Hotspot), Some(-3.0));
        assert_eq!(baseline.reading(Metric::Fan).value, Some(0.0));
        assert_eq!(baseline.reading(Metric::Fan).reported, 1);
        assert_eq!(tuned.reading(Metric::Fan).reported, 0);
        assert_eq!(change(Metric::Fan), None);
    }

    #[test]
    fn rejects_unrelated_and_out_of_bounds_archives() {
        let ordinary = capture(&[json!({})]);
        let mut ordinary = ordinary.as_object().unwrap().clone();
        ordinary.remove("radeon_model");
        let ordinary = archive("telemetry.json", &serde_json::to_vec(&ordinary).unwrap());
        let over_limit = capture(&vec![json!({}); MAX_INTERVALS + 1]);
        let over_limit = archive("telemetry.json", &serde_json::to_vec(&over_limit).unwrap());
        let oversized = archive(
            "telemetry.json",
            &vec![b' '; MAX_TELEMETRY_BYTES as usize + 1],
        );
        let nested = archive("ignored/telemetry.json", b"{}");
        let invalid_zip = tempfile::NamedTempFile::new().unwrap();
        for file in [ordinary, over_limit, oversized, nested, invalid_zip] {
            let error = Run::read_zip(file.path()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }
}
