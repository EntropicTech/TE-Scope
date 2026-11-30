use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub const STORAGE_EVENT_DAYS: u32 = 7;
pub const STORAGE_EVENT_LIMIT: usize = 50;
pub const SMART_NOTE: &str = "SMART is a point-in-time health report. Lifetime counters do not establish when an error occurred.";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageInventory {
    #[serde(with = "time::serde::rfc3339")]
    pub collected_at: OffsetDateTime,
    pub partial: bool,
    pub drives: Vec<DriveHealth>,
    pub recent_events: Option<StorageEvents>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriveHealth {
    pub disk_number: Option<u32>,
    pub model: Option<String>,
    pub bus: Option<String>,
    pub smart: SmartHealth,
}

impl DriveHealth {
    pub fn label(&self) -> String {
        let disk = self.disk_number.map_or_else(
            || "Disk number unavailable".to_owned(),
            |number| format!("Disk {number}"),
        );
        let model = self.model.as_deref().unwrap_or("Model unavailable");
        let bus = self.bus.as_deref().unwrap_or("Bus unavailable");
        format!("{disk} · {model} · {bus}")
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SmartHealth {
    Nvme { log: NvmeHealth },
    WindowsPrediction { failure_predicted: bool },
    Unavailable,
}

impl SmartHealth {
    pub fn summary(&self) -> String {
        match self {
            Self::Nvme { log } if log.critical_warning == 0 => {
                "NVMe reports no active SMART critical warnings.".into()
            }
            Self::Nvme { log } => format!(
                "NVMe SMART critical warning 0x{:02X}. {}",
                log.critical_warning,
                log.warnings()
            ),
            Self::WindowsPrediction {
                failure_predicted: true,
            } => "Windows storage driver predicts device failure.".into(),
            Self::WindowsPrediction {
                failure_predicted: false,
            } => "Windows storage driver reports no failure prediction.".into(),
            Self::Unavailable => {
                "SMART data unavailable through the Windows storage driver.".into()
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeHealth {
    pub critical_warning: u8,
    pub temperature_celsius: Option<i32>,
    pub available_spare_percent: Option<u8>,
    pub spare_threshold_percent: Option<u8>,
    pub estimated_endurance_used_percent: u8,
    pub power_on_hours: String,
    pub unsafe_shutdowns: String,
    pub media_errors: String,
    pub error_log_entries: String,
}

impl NvmeHealth {
    pub fn from_log_page(page: &[u8]) -> Option<Self> {
        let page = page.get(..512)?;
        // The NVMe SMART / Health log encodes these counters as unsigned little-endian 128-bit values.
        let counter = |offset| {
            let bytes = page.get(offset..offset + 16)?.try_into().ok()?;
            Some(u128::from_le_bytes(bytes).to_string())
        };
        let kelvin = u16::from_le_bytes([page[1], page[2]]);
        let percent = |value| (value <= 100).then_some(value);
        Some(Self {
            critical_warning: page[0],
            temperature_celsius: (!matches!(kelvin, 0 | u16::MAX))
                .then_some(i32::from(kelvin) - 273),
            available_spare_percent: percent(page[3]),
            spare_threshold_percent: percent(page[4]),
            estimated_endurance_used_percent: page[5],
            power_on_hours: counter(128)?,
            unsafe_shutdowns: counter(144)?,
            media_errors: counter(160)?,
            error_log_entries: counter(176)?,
        })
    }

    pub fn warnings(&self) -> String {
        const WARNINGS: [(u8, &str); 6] = [
            (1, "Available spare below threshold"),
            (2, "Temperature threshold exceeded or undershot"),
            (4, "Device reliability degraded"),
            (8, "Media placed in read-only mode"),
            (16, "Volatile memory backup failed"),
            (32, "Persistent memory region is unreliable or read-only"),
        ];
        WARNINGS
            .into_iter()
            .filter_map(|(bit, description)| {
                (self.critical_warning & bit != 0).then_some(description)
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub fn readings(&self) -> Vec<(&'static str, String)> {
        let percent = |value: Option<u8>| {
            value.map_or_else(|| "Unavailable".into(), |value| format!("{value}%"))
        };
        vec![
            (
                "Temperature",
                self.temperature_celsius
                    .map_or_else(|| "Unavailable".into(), |value| format!("{value} °C")),
            ),
            ("Available spare", percent(self.available_spare_percent)),
            ("Spare threshold", percent(self.spare_threshold_percent)),
            (
                "Estimated endurance used",
                if self.estimated_endurance_used_percent == 255 {
                    "255% or more".into()
                } else {
                    format!("{}%", self.estimated_endurance_used_percent)
                },
            ),
            ("Power-on hours", self.power_on_hours.clone()),
            ("Unsafe shutdowns", self.unsafe_shutdowns.clone()),
            ("Media and data-integrity errors", self.media_errors.clone()),
            (
                "Error-information log entries",
                self.error_log_entries.clone(),
            ),
        ]
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageEvents {
    pub partial: bool,
    pub events: Vec<StorageEvent>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageEvent {
    pub provider: String,
    pub event_id: u16,
    pub record_id: u64,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
}

impl StorageEvent {
    pub fn severity(&self) -> &'static str {
        match self.level {
            Some(1) => "Critical",
            Some(2) => "Error",
            Some(3) => "Warning",
            _ => "Severity unavailable",
        }
    }

    pub fn description(&self) -> &'static str {
        match (self.provider.to_ascii_lowercase().as_str(), self.event_id) {
            ("disk", 7) => "Bad block reported",
            ("disk", 11) => "Controller error reported",
            ("disk", 15) => "Device not ready",
            ("disk", 51) => "Paging I/O error reported",
            ("disk", 153) => "I/O operation retried",
            ("disk", 157) => "Disk surprise removal",
            (_, 129) => "Storage device reset",
            (_, 50 | 140) => "NTFS delayed write or flush failure",
            (_, 55 | 98) => "NTFS filesystem issue reported",
            _ => "Storage event",
        }
    }
}
