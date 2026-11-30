#![deny(unsafe_op_in_unsafe_fn)]

use std::{ffi::OsString, io, os::windows::ffi::OsStringExt, path::PathBuf, ptr};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        Com::CoTaskMemFree,
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::{GetActiveProcessorGroupCount, GetSystemTimes},
    },
    UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};
use windows_sys::core::GUID;

pub mod amd_sensors;
pub mod bugchecks;
pub mod checks;
pub mod cleanup;
pub mod cpu_topology;
pub mod desktop_tools;
pub mod disk_usage;
pub mod dism;
#[cfg(feature = "driver-update-check")]
pub mod driver_updates;
pub mod drivers;
mod events;
#[cfg(feature = "network-activity")]
pub mod firewall_status;
mod game_frame_stats;
pub mod game_frames;
pub mod gpu_sensor_host;
pub mod gpu_telemetry;
pub mod manual;
pub mod monitor_frame;
#[cfg(feature = "network-activity")]
pub mod network_endpoints;
pub mod network_telemetry;
pub mod pdh_telemetry;
pub mod preferences;
pub mod process_telemetry;
pub mod profile;
pub mod schedule;
pub mod startup;
pub mod storage;
pub mod storage_events;
pub mod telemetry_pipe;
pub mod timeline;
pub mod tray;
pub mod work_control;

pub const PRODUCT_DIRECTORY: &str = "TE Windows Optimizer";

pub fn state_directory() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramData).map(|path| path.join(PRODUCT_DIRECTORY))
}

pub fn user_state_directory() -> io::Result<PathBuf> {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
        .map(|path| path.join(PRODUCT_DIRECTORY))
}

fn install_directory() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles).map(|path| path.join(PRODUCT_DIRECTORY))
}

fn known_folder(folder: &GUID) -> io::Result<PathBuf> {
    let mut path = ptr::null_mut();
    // The shell allocates the returned NUL-terminated buffer with CoTaskMemAlloc.
    unsafe {
        let result = SHGetKnownFolderPath(folder, 0, ptr::null_mut(), &mut path);
        if result < 0 || path.is_null() {
            CoTaskMemFree(path.cast());
            return Err(io::Error::other(format!(
                "Cannot resolve Windows folder (0x{:08X})",
                result as u32
            )));
        }
        let mut length = 0;
        while *path.add(length) != 0 {
            length += 1;
        }
        let directory = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
            path, length,
        )));
        CoTaskMemFree(path.cast());
        Ok(directory)
    }
}

pub const SCAN_RECORD: &str = "component-store.json";
pub const SCAN_ATTEMPT_RECORD: &str = "component-store.attempt.json";
pub const DISM_REPAIR_RECORD: &str = "dism-repair.json";
pub const SMART_TEST_RECORD: &str = "smart-self-test.json";
pub const PRIVATE_STATE_DIRECTORY: &str = "Worker";

#[derive(Clone, Copy)]
pub struct CpuTimes {
    idle: u64,
    kernel: u64,
    user: u64,
}

impl CpuTimes {
    pub fn read() -> io::Result<Self> {
        let mut idle = blank_filetime();
        let mut kernel = blank_filetime();
        let mut user = blank_filetime();
        // All three pointers refer to independent, writable FILETIME values.
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            idle: ticks(idle),
            kernel: ticks(kernel),
            user: ticks(user),
        })
    }

    pub fn busy_since(self, previous: Self) -> Option<f64> {
        let idle = self.idle.checked_sub(previous.idle)?;
        let kernel = self.kernel.checked_sub(previous.kernel)?;
        let user = self.user.checked_sub(previous.user)?;
        let total = kernel.checked_add(user)?;
        let busy = total.checked_sub(idle)?;
        (total != 0).then(|| 100.0 * busy as f64 / total as f64)
    }
}

/// System-wide busy time from native ticks on a machine with one processor group.
pub struct SystemCpuSampler {
    single_group: bool,
    previous: Option<CpuTimes>,
}

impl Default for SystemCpuSampler {
    fn default() -> Self {
        // Windows exposes the active group count without taking any pointers or handles.
        let single_group = unsafe { GetActiveProcessorGroupCount() } == 1;
        Self {
            single_group,
            previous: None,
        }
    }
}

impl SystemCpuSampler {
    pub fn sample(&mut self) -> Option<f64> {
        if !self.single_group {
            return None;
        }
        let current = CpuTimes::read().ok();
        let previous = std::mem::replace(&mut self.previous, current);
        current?.busy_since(previous?)
    }
}

fn blank_filetime() -> FILETIME {
    FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }
}

fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct PhysicalMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl PhysicalMemory {
    pub fn read() -> io::Result<Self> {
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            dwMemoryLoad: 0,
            ullTotalPhys: 0,
            ullAvailPhys: 0,
            ullTotalPageFile: 0,
            ullAvailPageFile: 0,
            ullTotalVirtual: 0,
            ullAvailVirtual: 0,
            ullAvailExtendedVirtual: 0,
        };
        // The buffer has the required size and remains live during the call.
        if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            total_bytes: status.ullTotalPhys,
            available_bytes: status.ullAvailPhys,
        })
    }
}
