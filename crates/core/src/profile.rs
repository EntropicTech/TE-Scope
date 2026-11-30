use crate::{DriverClass, ScanRecord};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemProfile {
    #[serde(with = "time::serde::rfc3339")]
    pub collected_at: OffsetDateTime,
    pub windows_edition: Option<String>,
    pub windows_release: Option<String>,
    pub windows_build: Option<String>,
    pub architecture: Option<String>,
    pub firmware_mode: Option<String>,
    pub secure_boot: Option<bool>,
    pub bios_vendor: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub system_vendor: Option<String>,
    pub system_model: Option<String>,
    pub board_model: Option<String>,
    pub cpu_model: Option<String>,
    pub logical_processors: Option<u32>,
    pub installed_memory_bytes: Option<u64>,
    pub usable_memory_bytes: Option<u64>,
    pub uptime_seconds: Option<u64>,
    pub volumes: Option<Vec<ProfileVolume>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileVolume {
    pub drive: char,
    pub filesystem: Option<String>,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
}

pub struct ProfileRow {
    pub section: &'static str,
    pub name: String,
    pub value: String,
}

impl ProfileRow {
    fn new(section: &'static str, name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            section,
            name: name.into(),
            value: value.into(),
        }
    }

    pub fn matches(&self, query: &str) -> bool {
        if query.trim().is_empty() {
            return true;
        }
        let fields = format!("{} {} {}", self.section, self.name, self.value).to_lowercase();
        query
            .split_whitespace()
            .all(|word| fields.contains(&word.to_lowercase()))
    }
}

impl ScanRecord {
    pub fn profile_rows(&self) -> Vec<ProfileRow> {
        let Some(profile) = &self.profile else {
            return Vec::new();
        };
        let text = |value: &Option<String>| value.clone().unwrap_or_else(|| "Unavailable".into());
        let mut rows = vec![
            ProfileRow::new("Windows", "Edition", text(&profile.windows_edition)),
            ProfileRow::new("Windows", "Release", text(&profile.windows_release)),
            ProfileRow::new("Windows", "OS build", text(&profile.windows_build)),
            ProfileRow::new("Windows", "Architecture", text(&profile.architecture)),
            ProfileRow::new(
                "Windows",
                "Uptime at capture",
                profile.uptime_seconds.map_or_else(
                    || "Unavailable".into(),
                    |seconds| {
                        format!(
                            "{}d {}h {}m",
                            seconds / 86400,
                            seconds / 3600 % 24,
                            seconds / 60 % 60
                        )
                    },
                ),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "System manufacturer",
                text(&profile.system_vendor),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "System model",
                text(&profile.system_model),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "Motherboard",
                text(&profile.board_model),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "Boot mode",
                text(&profile.firmware_mode),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "Secure Boot",
                match profile.secure_boot {
                    Some(true) => "Enabled",
                    Some(false) => "Disabled",
                    None if profile.firmware_mode.as_deref() == Some("Legacy BIOS") => {
                        "Unavailable in legacy mode"
                    }
                    None => "Unavailable",
                },
            ),
            ProfileRow::new(
                "Computer and firmware",
                "BIOS vendor",
                text(&profile.bios_vendor),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "BIOS version",
                text(&profile.bios_version),
            ),
            ProfileRow::new(
                "Computer and firmware",
                "BIOS date",
                text(&profile.bios_date),
            ),
            ProfileRow::new("CPU and memory", "Processor", text(&profile.cpu_model)),
            ProfileRow::new(
                "CPU and memory",
                "Logical processors",
                profile
                    .logical_processors
                    .map_or_else(|| "Unavailable".into(), |count| count.to_string()),
            ),
            ProfileRow::new(
                "CPU and memory",
                "Installed RAM",
                gib(profile.installed_memory_bytes),
            ),
            ProfileRow::new(
                "CPU and memory",
                "RAM usable by Windows",
                gib(profile.usable_memory_bytes),
            ),
        ];
        match &profile.volumes {
            Some(volumes) if !volumes.is_empty() => {
                for volume in volumes {
                    rows.push(ProfileRow::new(
                        "Storage",
                        format!("Volume {}:", volume.drive),
                        format!(
                            "{} · {} total · {} free",
                            text(&volume.filesystem),
                            gib(volume.total_bytes),
                            gib(volume.free_bytes)
                        ),
                    ));
                }
            }
            Some(_) => rows.push(ProfileRow::new(
                "Storage",
                "Local fixed volumes",
                "None found",
            )),
            None => rows.push(ProfileRow::new(
                "Storage",
                "Local fixed volumes",
                "Unavailable",
            )),
        }
        if let Some(storage) = &self.storage {
            for disk in &storage.drives {
                rows.push(ProfileRow::new("Storage", "Physical disk", disk.label()));
            }
        }
        for (class, section) in [
            (DriverClass::StorageController, "Storage"),
            (DriverClass::Display, "Graphics"),
            (DriverClass::Network, "Network adapters"),
        ] {
            let Some(inventory) = &self.drivers else {
                rows.push(ProfileRow::new(section, "Device inventory", "Unavailable"));
                continue;
            };
            let mut any = false;
            for device in inventory
                .devices
                .iter()
                .filter(|device| device.class == class)
            {
                any = true;
                rows.push(ProfileRow::new(
                    section,
                    device
                        .name
                        .as_deref()
                        .unwrap_or("Device description unavailable"),
                    format!("{} · {}", device.package_label(), device.status.label()),
                ));
            }
            if !any {
                rows.push(ProfileRow::new(
                    section,
                    "Device inventory",
                    if inventory.partial {
                        "Incomplete"
                    } else {
                        "None found"
                    },
                ));
            }
        }
        rows
    }
}

fn gib(bytes: Option<u64>) -> String {
    bytes.map_or_else(
        || "Unavailable".to_owned(),
        |bytes| format!("{:.1} GiB", bytes as f64 / 1_073_741_824.0),
    )
}
