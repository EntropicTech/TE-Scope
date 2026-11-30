use std::{
    collections::HashMap,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::Instant,
};

use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, FILETIME, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        SystemInformation::GetSystemTimePreciseAsFileTime,
        Threading::{
            ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetProcessTimes, OpenProcess,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

const MAX_PROCESSES: usize = 2048;
const MAX_ROWS: usize = 15;

#[derive(Debug)]
pub struct ProcessMetric {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: Option<f64>,
    pub working_set_bytes: Option<u64>,
}

#[derive(Debug)]
pub struct ProcessFrame {
    /// Processes with at least one readable metric or a CPU baseline.
    pub sampled: usize,
    /// Enumerated processes for which neither memory nor a CPU baseline was readable.
    pub unavailable: usize,
    /// Additional process entries existed beyond the inspection limit.
    pub truncated: bool,
    pub rows: Vec<ProcessMetric>,
}

#[derive(Default)]
pub struct ProcessSampler {
    previous: HashMap<u32, CpuReading>,
}

struct CpuReading {
    creation_time: u64,
    running_ticks: u64,
    read_at: Instant,
    logical_processors: u32,
}

impl CpuReading {
    fn percent_since(&self, previous: &Self) -> Option<f64> {
        if self.creation_time != previous.creation_time
            || self.logical_processors == 0
            || self.logical_processors != previous.logical_processors
        {
            return None;
        }
        let seconds = self.read_at.checked_duration_since(previous.read_at)?;
        if seconds.is_zero() {
            return None;
        }
        let delta = self.running_ticks.checked_sub(previous.running_ticks)?;
        let capacity_ticks =
            seconds.as_secs_f64() * 10_000_000.0 * f64::from(self.logical_processors);
        Some((delta as f64 / capacity_ticks * 100.0).min(100.0))
    }
}

impl ProcessSampler {
    pub fn sample(&mut self) -> io::Result<ProcessFrame> {
        let previous = std::mem::take(&mut self.previous);
        let mut current = HashMap::new();
        let mut frame = ProcessFrame {
            sampled: 0,
            unavailable: 0,
            truncated: false,
            rows: Vec::new(),
        };

        // SAFETY: This system-wide query accepts the all-groups value and borrows no resources.
        let logical_processors = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
        let mut snapshot_started = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: The function writes one FILETIME synchronously to this live stack slot.
        unsafe { GetSystemTimePreciseAsFileTime(&mut snapshot_started) };
        let snapshot_started = filetime_ticks(snapshot_started);

        // SAFETY: TH32CS_SNAPPROCESS requests only processes and ignores the PID argument.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: On success the API returns a new handle that OwnedHandle closes exactly once.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };

        // SAFETY: PROCESSENTRY32W contains integers and a fixed UTF-16 array, all valid when zeroed.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: The snapshot is live and the uniquely borrowed entry has the required size.
        let mut has_entry =
            enumeration_result(unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) })?;

        while has_entry && frame.sampled + frame.unavailable < MAX_PROCESSES {
            let pid = entry.th32ProcessID;
            let (reading, working_set_bytes) =
                read_process(pid, logical_processors, snapshot_started);
            if reading.is_some() || working_set_bytes.is_some() {
                frame.sampled += 1;
                let cpu_percent = reading.and_then(|reading| {
                    let percent = previous
                        .get(&pid)
                        .and_then(|old| reading.percent_since(old));
                    current.insert(pid, reading);
                    percent
                });
                let name_end = entry
                    .szExeFile
                    .iter()
                    .position(|character| *character == 0)
                    .unwrap_or(entry.szExeFile.len());
                frame.rows.push(ProcessMetric {
                    pid,
                    name: String::from_utf16_lossy(&entry.szExeFile[..name_end]),
                    cpu_percent,
                    working_set_bytes,
                });
            } else {
                frame.unavailable += 1;
            }

            // SAFETY: Enumeration remains on this thread with the same live snapshot and buffer.
            has_entry = enumeration_result(unsafe {
                Process32NextW(snapshot.as_raw_handle(), &mut entry)
            })?;
        }

        frame.truncated = has_entry;
        frame.rows.sort_unstable_by(|left, right| {
            right
                .cpu_percent
                .unwrap_or(-1.0)
                .total_cmp(&left.cpu_percent.unwrap_or(-1.0))
                .then_with(|| right.working_set_bytes.cmp(&left.working_set_bytes))
                .then_with(|| left.pid.cmp(&right.pid))
        });
        frame.rows.truncate(MAX_ROWS);
        self.previous = current;
        Ok(frame)
    }
}

fn enumeration_result(result: i32) -> io::Result<bool> {
    if result != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

fn read_process(
    pid: u32,
    logical_processors: u32,
    snapshot_started: u64,
) -> (Option<CpuReading>, Option<u64>) {
    // SAFETY: OpenProcess takes scalar arguments and limiting access does not grant remote reads.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return (None, None);
    }
    // SAFETY: OpenProcess created this non-null owned handle, which is closed once by OwnedHandle.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: The handle remains live and the four distinct FILETIME outputs are valid for the call.
    let got_times = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    let read_at = Instant::now();
    let creation_time = filetime_ticks(creation);
    // A PID reused since the snapshot began could pair the old name with a new process.
    if got_times == 0 || creation_time > snapshot_started {
        return (None, None);
    }
    let cpu = filetime_ticks(kernel)
        .checked_add(filetime_ticks(user))
        .map(|running_ticks| CpuReading {
            creation_time,
            running_ticks,
            read_at,
            logical_processors,
        });

    // SAFETY: PROCESS_MEMORY_COUNTERS contains only integers, all valid when zeroed.
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: The live handle has limited query access, and the output pointer and size match.
    let got_memory =
        unsafe { K32GetProcessMemoryInfo(handle.as_raw_handle(), &mut counters, counters.cb) };
    let memory = (got_memory != 0).then_some(counters.WorkingSetSize as u64);
    (cpu, memory)
}

fn filetime_ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cpu_delta_uses_elapsed_machine_capacity_for_same_process_only() {
        let previous = CpuReading {
            creation_time: 1,
            running_ticks: 0,
            read_at: Instant::now(),
            logical_processors: 4,
        };
        let mut current = CpuReading {
            running_ticks: 20_000_000,
            read_at: previous.read_at + Duration::from_secs(2),
            ..previous
        };
        assert_eq!(current.percent_since(&previous), Some(25.0));

        current.creation_time += 1;
        assert_eq!(current.percent_since(&previous), None);
    }
}
