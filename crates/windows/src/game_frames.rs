//! On-demand application present timing from Windows graphics ETW providers.
pub use crate::game_frame_stats::FrameRates;
use crate::game_frame_stats::Statistics;
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr, slice,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
};
use windows_sys::{
    Win32::{
        Foundation::{FILETIME, HWND, LPARAM, WAIT_TIMEOUT},
        System::{
            Diagnostics::Etw::*,
            Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{
                GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, WaitForSingleObject,
            },
        },
        UI::WindowsAndMessaging::{
            EnumWindows, GW_OWNER, GetWindow, GetWindowTextW, GetWindowThreadProcessId,
            IsWindowVisible,
        },
    },
    core::GUID,
};

const DXGI: GUID = GUID::from_u128(0xca11c036_0102_4a2d_a6ad_f03cfed5d3c9);
const D3D9: GUID = GUID::from_u128(0x783aca0a_790e_4d7f_8451_aa850511c6b9);
const PRESENT_EVENTS: u64 = 0x8000_0000_0000_0002;
const DXGI_PRESENT_TEST: u32 = 1;
const D3D9_DO_NOT_FLIP: u32 = 4;
const SESSION_NAME: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pid: u32,
    created: u64,
}

pub struct GameWindow {
    pub target: Target,
    pub title: String,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
pub enum Status {
    #[default]
    Inactive,
    Waiting,
    Exited,
    Error(u32),
    Live(FrameRates),
}

impl Target {
    fn open(pid: u32) -> io::Result<(Self, OwnedHandle)> {
        if pid == 0
            || pid == std::process::id()
            || process_session(pid)? != process_session(std::process::id())?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Game must be in the current Windows session",
            ));
        }
        // Request only process identity and exit state. No memory or modification rights.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // OpenProcess returned a new handle. OwnedHandle closes it exactly once.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let [mut created, mut exited, mut kernel, mut user] = [FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        }; 4];
        // All four output FILETIMEs are writable and the process handle stays live.
        if unsafe { GetProcessTimes(raw, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let created = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        Ok((Self { pid, created }, handle))
    }
}

fn process_session(pid: u32) -> io::Result<u32> {
    let mut id = 0;
    // The output slot remains valid for the synchronous call.
    if unsafe { ProcessIdToSessionId(pid, &mut id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(id)
}

pub fn windows() -> Vec<GameWindow> {
    let mut candidates = Vec::new();
    // EnumWindows invokes the callback synchronously on this thread. The context is an
    // exclusive borrow of the vector until enumeration returns.
    unsafe { EnumWindows(Some(list_window), ptr::from_mut(&mut candidates) as LPARAM) };
    candidates.sort_by_cached_key(|window: &GameWindow| window.title.to_lowercase());
    candidates
}

unsafe extern "system" fn list_window(window: HWND, context: LPARAM) -> i32 {
    // EnumWindows supplies a live window and our own vector pointer for this call.
    let candidates = unsafe { &mut *(context as *mut Vec<GameWindow>) };
    if candidates.len() >= 128 {
        return 0;
    }
    // HWNDs can disappear between calls. The read-only functions return failure in that case.
    if unsafe { IsWindowVisible(window) == 0 || !GetWindow(window, GW_OWNER).is_null() } {
        return 1;
    }
    let mut title = [0; 260];
    let mut pid = 0;
    // The title array and PID slot are writable and have the supplied length.
    let length = unsafe {
        GetWindowThreadProcessId(window, &mut pid);
        GetWindowTextW(window, title.as_mut_ptr(), title.len() as i32)
    };
    if length > 0
        && let Ok((target, _)) = Target::open(pid)
    {
        let title = String::from_utf16_lossy(&title[..length as usize]);
        if !title.trim().is_empty()
            && !title.starts_with("TE Windows Optimizer")
            && !candidates
                .iter()
                .any(|item| item.target == target && item.title == title)
        {
            // A minimized game's title still identifies it when choosing a window.
            candidates.push(GameWindow { target, title });
        }
    }
    1
}

#[repr(C)]
struct TraceProperties {
    properties: EVENT_TRACE_PROPERTIES,
    name: [u16; SESSION_NAME],
}

impl TraceProperties {
    fn new() -> Self {
        // This Win32 structure consists of integers, pointers and integer unions, all valid
        // when zeroed. The name buffer follows the aligned properties in writable storage.
        let mut out: Self = unsafe { mem::zeroed() };
        out.properties.Wnode.BufferSize = mem::size_of::<Self>() as u32;
        out.properties.LoggerNameOffset = mem::offset_of!(Self, name) as u32;
        out
    }
}

struct Session(CONTROLTRACE_HANDLE);

impl Session {
    fn start(name: &[u16]) -> io::Result<Self> {
        let mut buffer = TraceProperties::new();
        let config = &mut buffer.properties;
        config.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        config.Wnode.ClientContext = 1; // QPC timestamps.
        config.BufferSize = 16;
        config.MinimumBuffers = 4;
        config.MaximumBuffers = 8;
        config.FlushTimer = 1;
        config.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        // The terminated name and complete properties buffer stay live through StartTrace.
        let code = unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut buffer.properties) };
        win_status(code).map(|()| Self(handle))
    }

    fn enable(
        &self,
        provider: &GUID,
        pid: u32,
        ids: [u16; 4],
        count: u16,
        keyword: u64,
    ) -> io::Result<()> {
        #[repr(C)]
        struct EventFilter {
            include: u8,
            reserved: u8,
            count: u16,
            ids: [u16; 4],
        }
        let events = EventFilter {
            include: 1,
            reserved: 0,
            count,
            ids,
        };
        let mut filters = [
            EVENT_FILTER_DESCRIPTOR {
                Ptr: ptr::from_ref(&pid) as u64,
                Size: 4,
                Type: EVENT_FILTER_TYPE_PID,
            },
            EVENT_FILTER_DESCRIPTOR {
                Ptr: ptr::from_ref(&events) as u64,
                Size: (mem::offset_of!(EventFilter, ids)
                    + usize::from(count) * mem::size_of::<u16>()) as u32,
                Type: EVENT_FILTER_TYPE_EVENT_ID,
            },
        ];
        // EnableTraceEx2 reads these two bounded filter buffers synchronously.
        let parameters = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableProperty: 0,
            ControlFlags: 0,
            SourceId: GUID::from_u128(0),
            EnableFilterDesc: filters.as_mut_ptr(),
            FilterDescCount: filters.len() as u32,
        };
        let code = unsafe {
            EnableTraceEx2(
                self.0,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                0,
                keyword,
                0,
                0,
                &parameters,
            )
        };
        win_status(code)
    }

    fn losses(&self) -> io::Result<(u32, u32)> {
        let mut buffer = TraceProperties::new();
        // The live controller handle and full writable properties buffer are valid.
        let code = unsafe {
            ControlTraceW(
                self.0,
                ptr::null(),
                &mut buffer.properties,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        win_status(code)?;
        Ok((
            buffer.properties.EventsLost,
            buffer.properties.RealTimeBuffersLost,
        ))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut buffer = TraceProperties::new();
        // This is the sole owner of this particular session and stops it by handle.
        unsafe {
            ControlTraceW(
                self.0,
                ptr::null(),
                &mut buffer.properties,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }
}

struct Context {
    pid: u32,
    stats: Mutex<Statistics>,
}

pub struct Trace {
    process: OwnedHandle,
    consumer: PROCESSTRACE_HANDLE,
    session: Option<Session>,
    worker: Option<JoinHandle<u32>>,
    context: Arc<Context>,
    last_loss: (u32, u32),
    scratch: Vec<i64>,
}

impl Trace {
    pub fn start(target: Target) -> io::Result<Self> {
        let (observed, process) = Target::open(target.pid)?;
        if observed != target {
            return Err(io::Error::from_raw_os_error(1168));
        }
        let mut frequency = 0;
        // QPC writes one i64. Windows supplies the same clock to real-time ETW.
        if unsafe { QueryPerformanceFrequency(&mut frequency) } == 0 || frequency <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut name = format!(
            "TE Windows Optimizer Game Frames {}",
            process_session(std::process::id())?
        )
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
        let session = Session::start(&name)?;
        session.enable(&DXGI, target.pid, [42, 43, 55, 56], 4, PRESENT_EVENTS)?;
        session.enable(&D3D9, target.pid, [1, 2, 0, 0], 2, PRESENT_EVENTS)?;
        let context = Arc::new(Context {
            pid: target.pid,
            stats: Mutex::new(Statistics::new(frequency)),
        });
        // All-zero is the documented initialization of this C options structure.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { mem::zeroed() };
        logfile.LoggerName = name.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
            | PROCESS_TRACE_MODE_EVENT_RECORD
            | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        logfile.Context = Arc::as_ptr(&context) as *mut c_void;
        // The buffer and name live through OpenTrace. The worker retains the callback context
        // until ProcessTrace returns and no new callback can run.
        let consumer = unsafe { OpenTraceW(&mut logfile) };
        if consumer.Value == u64::MAX {
            return Err(io::Error::last_os_error());
        }
        let callback_context = Arc::clone(&context);
        let worker = thread::Builder::new()
            .name("game-present-events".into())
            .spawn(move || {
                // The sole consumer uses this handle until CloseTrace cancels delivery.
                let result = unsafe { ProcessTrace(&consumer, 1, ptr::null(), ptr::null()) };
                drop(callback_context);
                result
            });
        match worker {
            Ok(worker) => Ok(Self {
                process,
                consumer,
                session: Some(session),
                worker: Some(worker),
                context,
                last_loss: (0, 0),
                scratch: Vec::new(),
            }),
            Err(error) => {
                // No consumer thread started. This handle is ours and nobody else uses it.
                unsafe { CloseTrace(consumer) };
                Err(error)
            }
        }
    }

    pub fn sample(&mut self) -> Status {
        // The owning handle pins the chosen process identity even if Windows reuses its PID.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Status::Exited;
        }
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let code = self
                .worker
                .take()
                .and_then(|thread| thread.join().ok())
                .unwrap_or(0);
            return Status::Error(code);
        }
        let Some(session) = &self.session else {
            return Status::Inactive;
        };
        let loss = match session.losses() {
            Ok(loss) => loss,
            Err(error) => return Status::Error(error.raw_os_error().unwrap_or(0) as u32),
        };
        let Ok(mut stats) = self.context.stats.lock() else {
            return Status::Error(0);
        };
        if std::mem::replace(&mut self.last_loss, loss) != loss {
            stats.clear();
            return Status::Waiting;
        }
        let mut now = 0;
        // The QPC slot is valid for the call and the same domain as raw event timestamps.
        if unsafe { QueryPerformanceCounter(&mut now) } == 0 {
            return Status::Waiting;
        }
        stats
            .recent(now, &mut self.scratch)
            .map_or(Status::Waiting, Status::Live)
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        // CloseTrace can be called concurrently with ProcessTrace in real-time mode. Stopping
        // the controller ends delivery too. Join before releasing the callback context.
        unsafe { CloseTrace(self.consumer) };
        drop(self.session.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

unsafe extern "system" fn on_event(event: *mut EVENT_RECORD) {
    if event.is_null() {
        return;
    }
    // ETW owns the event record and bounded event data for this callback. The consumer
    // thread owns an Arc of our Context for the entire ProcessTrace call.
    let event = unsafe { &*event };
    if event.UserContext.is_null() || event.UserData.is_null() {
        return;
    }
    let context = unsafe { &*event.UserContext.cast::<Context>() };
    let header = &event.EventHeader;
    if context.pid != header.ProcessId || header.EventDescriptor.Version != 0 {
        return;
    }
    let provider = &header.ProviderId;
    let kind = if equal_guid(provider, &DXGI) {
        match header.EventDescriptor.Id {
            42 => (0, true),
            43 => (0, false),
            55 => (1, true),
            56 => (1, false),
            _ => return,
        }
    } else if equal_guid(provider, &D3D9) {
        match header.EventDescriptor.Id {
            1 => (2, true),
            2 => (2, false),
            _ => return,
        }
    } else {
        return;
    };
    // The payload is borrowed only for this call and read in byte order without alignment assumptions.
    let bytes = unsafe {
        slice::from_raw_parts(
            event.UserData.cast::<u8>(),
            usize::from(event.UserDataLength),
        )
    };
    let Ok(mut stats) = context.stats.lock() else {
        return;
    };
    let thread = header.ThreadId;
    let timestamp = header.TimeStamp;
    let (api, start) = kind;
    if start {
        let short = u32::from(header.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0;
        let Some((stream, flags)) = present_payload(bytes, short) else {
            return;
        };
        // A test-only Present must cancel any unpaired start on this thread.
        let ignored = if api < 2 {
            DXGI_PRESENT_TEST
        } else {
            D3D9_DO_NOT_FLIP
        };
        if flags & ignored != 0 || stream == 0 {
            stats.end(api, thread, false, timestamp);
        } else {
            stats.start(api, thread, stream, timestamp);
        }
    } else if let Some(code) = bytes
        .get(..4)
        .and_then(|code| code.try_into().ok())
        .map(u32::from_le_bytes)
    {
        stats.end(api, thread, code == 0, timestamp);
    }
}

fn equal_guid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

fn present_payload(bytes: &[u8], short_pointer: bool) -> Option<(u64, u32)> {
    let (stream, offset) = if short_pointer {
        (
            u64::from(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?)),
            4,
        )
    } else {
        (u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?), 8)
    };
    Some((
        stream,
        u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?),
    ))
}

fn win_status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn present_schema_validates_both_pointer_widths() {
        let data = [10, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0];
        assert_eq!(present_payload(&data, true), Some((10, 1)));
        assert_eq!(present_payload(&data, false), Some(((1 << 32) + 10, 5)));
        assert!(present_payload(&data[..7], true).is_none());
        assert!(present_payload(&data[..11], false).is_none());
    }

    #[test]
    #[ignore = "requires two running Direct3D fixtures and Windows ETW permission"]
    fn live_trace_tracks_only_the_selected_directx_process() {
        let fixture = |variable| {
            let pid = std::env::var(variable).expect(variable).parse().unwrap();
            Target::open(pid).unwrap().0
        };
        let slower = fixture("TE_OPTIMIZER_FRAME_FIXTURE_30");
        let faster = fixture("TE_OPTIMIZER_FRAME_FIXTURE_60");
        let observe = |target| {
            let mut trace = Trace::start(target).expect("start scoped ETW session");
            let mut live = None;
            for _ in 0..6 {
                thread::sleep(std::time::Duration::from_millis(1100));
                match trace.sample() {
                    Status::Live(rates) if rates.low_fps.is_some() => live = Some(rates),
                    Status::Error(code) => panic!("Windows trace returned {code}"),
                    other => println!("Priming: {other:?}"),
                }
            }
            live.expect("collect at least 100 frame intervals")
        };
        let fast = observe(faster);
        let slow = observe(slower);
        println!("Fast fixture: {fast:?}\nSlow fixture: {slow:?}");
        assert!(fast.fps > slow.fps * 1.5 && fast.mean_ms < slow.mean_ms);
        assert!(fast.low_fps.unwrap() < fast.fps * 0.8);
        assert!(slow.low_fps.unwrap() < slow.fps * 1.2);
    }
}
