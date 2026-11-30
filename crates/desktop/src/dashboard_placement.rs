use crate::preferences::write_json;
use optimizer_windows::{tray, user_state_directory};
use std::{
    fs::{self, File},
    io::Read,
    path::PathBuf,
};

const MAX_PLACEMENT_BYTES: u64 = 4096;

fn path() -> Option<PathBuf> {
    Some(
        user_state_directory()
            .ok()?
            .join("dashboard-placement.json"),
    )
}

pub fn load() -> Option<tray::DashboardPlacement> {
    let file = File::open(path()?).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PLACEMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_PLACEMENT_BYTES)
        .then(|| serde_json::from_slice(&bytes).ok())
        .flatten()
}

pub fn save() {
    if let Some(placement) = tray::dashboard_placement()
        && let Some(path) = path()
        && let Some(parent) = path.parent()
        && let Ok(bytes) = serde_json::to_vec(&placement)
        && fs::create_dir_all(parent).is_ok()
    {
        let _ = write_json(&path, &bytes);
    }
}
