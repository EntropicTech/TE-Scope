//! The unelevated notification-area host. The dashboard renders in a child process.

mod health;

use crate::{PRODUCT_DIRECTORY, gpu_sensor_host::kill_on_close_job};
use serde::{Deserialize, Serialize};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::{self, Child, Command},
    ptr,
    sync::atomic::{AtomicU32, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WAIT_FAILED,
            WAIT_OBJECT_0, WPARAM,
        },
        System::{
            JobObjects::AssignProcessToJobObject,
            LibraryLoader::GetModuleHandleW,
            Threading::{CreateMutexW, INFINITE},
        },
        UI::{
            Shell::{
                NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_SETFOCUS,
                NIM_SETVERSION, NIN_BALLOONHIDE, NIN_BALLOONSHOW, NIN_BALLOONTIMEOUT,
                NIN_BALLOONUSERCLICK, NIN_SELECT, NINF_KEY, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            WindowsAndMessaging::{
                AllowSetForegroundWindow, AppendMenuW, CreatePopupMenu, CreateWindowExW,
                DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowExW,
                FindWindowW, GetLastActivePopup, GetWindowThreadProcessId, IDI_APPLICATION,
                IsIconic, LoadIconW, MF_STRING, MSG, MWMO_INPUTAVAILABLE,
                MsgWaitForMultipleObjectsEx, PM_REMOVE, PeekMessageW, PostMessageW, QS_ALLINPUT,
                RegisterClassW, RegisterWindowMessageW, SW_RESTORE, SW_SHOWMAXIMIZED,
                SW_SHOWNORMAL, SetForegroundWindow, SetWindowPlacement, ShowWindowAsync,
                TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage,
                WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_NULL, WM_QUIT, WNDCLASSW,
            },
        },
    },
    core::{PCWSTR, w},
};

pub const DASHBOARD_ARGUMENT: &str = "--dashboard";
pub const MONITOR_ARGUMENT: &str = "--telemetry-monitor";
pub const MANAGED_ARGUMENT: &str = "--tray-managed";
pub const MONITOR_TITLE: &str = "TE Windows Optimizer Telemetry";

const HOST_CLASS: PCWSTR = w!("TEWindowsOptimizer.NotificationArea");
const INSTANCE_NAME: PCWSTR = w!(r"Local\TEWindowsOptimizer.NotificationArea");
const DASHBOARD_TITLE: PCWSTR = w!("TE Windows Optimizer");
const MONITOR_TITLE_WIDE: PCWSTR = w!("TE Windows Optimizer Telemetry");
const ICON_CALLBACK: u32 = WM_APP + 1;
const NIN_KEYSELECT: u32 = NIN_SELECT | NINF_KEY;
const OPEN_DASHBOARD: u32 = WM_APP + 2;
const QUIT: u32 = WM_APP + 3;
const RESTORE_ICON: u32 = WM_APP + 4;
const DASHBOARD_READY: u32 = WM_APP + 5;
const OPEN_MONITOR: u32 = WM_APP + 6;
const HEALTH_ALERT_EVENT: u32 = WM_APP + 7;
const OPEN_HEALTH_HISTORY: u32 = WM_APP + 8;
const MENU_OPEN: usize = 1;
const MENU_QUIT: usize = 2;
const MENU_MONITOR: usize = 3;
const MENU_HEALTH_HISTORY: usize = 4;
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

/// Run the host on the main thread. Return false if the dashboard should run
/// directly because the Windows shell could not register an icon.
pub fn run() -> io::Result<bool> {
    // The session-local name is static and NUL-terminated. Capture last error
    // immediately to distinguish the first handle from subsequent launches.
    let (instance, exists) = unsafe {
        let handle = CreateMutexW(ptr::null(), 0, INSTANCE_NAME);
        let error = GetLastError();
        if handle.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        (
            OwnedHandle::from_raw_handle(handle),
            error == ERROR_ALREADY_EXISTS,
        )
    };
    if exists {
        activate_existing();
        return Ok(true);
    }

    let window = TrayWindow::new()?;
    if !window.add_icon() {
        return Ok(false);
    }
    let executable = std::env::current_exe()?;
    let job = kill_on_close_job().ok();
    let mut dashboard = None;
    open_window(&executable, &mut dashboard, Window::Dashboard, job.as_ref())?;
    let result = run_loop(&window, &executable, dashboard, job.as_ref());
    drop(window);
    drop(instance);
    result.map(|()| true)
}

fn activate_existing() {
    // A concurrent launch can observe the mutex before the first host has a
    // window. Retry only on that launch path, never in the resident host.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        // The class name is static. The HWND is used only for Win32 calls.
        unsafe {
            let window = FindWindowW(HOST_CLASS, ptr::null());
            if !window.is_null() {
                let mut pid = 0;
                GetWindowThreadProcessId(window, &mut pid);
                if pid != 0 {
                    AllowSetForegroundWindow(pid);
                }
                PostMessageW(window, OPEN_DASHBOARD, 0, 0);
                return;
            }
        }
        if Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Called once by the dashboard after creating its window. If the host has
/// received Quit during startup, it can now request a normal window close.
pub fn dashboard_ready() {
    // The host checks this numeric PID against the child handle it owns.
    unsafe {
        let host = FindWindowW(HOST_CLASS, ptr::null());
        if !host.is_null() {
            PostMessageW(host, DASHBOARD_READY, process::id() as usize, 0);
        }
    }
}

pub fn open_monitor(profile: u32, managed: bool) -> io::Result<()> {
    if managed {
        // This static window class identifies the notification host in the current session.
        let sent = unsafe {
            let host = FindWindowW(HOST_CLASS, ptr::null());
            !host.is_null()
                && PostMessageW(host, OPEN_MONITOR, process::id() as usize, profile as isize) != 0
        };
        if sent {
            return Ok(());
        }
        return Err(io::Error::other(
            "The notification-area host is unavailable.",
        ));
    }
    Command::new(std::env::current_exe()?)
        .arg(MONITOR_ARGUMENT)
        .arg(profile.to_string())
        .spawn()?;
    Ok(())
}

#[cfg(feature = "appearance-events")]
static APPEARANCE_CHANGED: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| {
    // The registered name is a static, NUL-terminated string.
    unsafe { RegisterWindowMessageW(w!("TEWindowsOptimizer.AppearanceChanged.v1")) }
});

static HEALTH_ALERT_OPENED: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| {
    // The registered name is a static, NUL-terminated string.
    unsafe { RegisterWindowMessageW(w!("TEWindowsOptimizer.HealthAlertOpened.v1")) }
});

static HEALTH_HISTORY_OPENED: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| {
    // The registered name is a static, NUL-terminated string.
    unsafe { RegisterWindowMessageW(w!("TEWindowsOptimizer.HealthHistoryOpened.v1")) }
});

#[derive(Clone, Copy)]
pub enum HealthRequest {
    Finding,
    History,
}

impl HealthRequest {
    fn message(self) -> u32 {
        match self {
            Self::Finding => *HEALTH_ALERT_OPENED,
            Self::History => *HEALTH_HISTORY_OPENED,
        }
    }
}

#[cfg(feature = "appearance-events")]
pub enum ShellEvent {
    AppearanceChanged,
    Health(HealthRequest),
}

#[cfg(feature = "appearance-events")]
pub fn read_health_alert() -> io::Result<optimizer_core::health_alerts::Details> {
    health::read_selection()
}

#[cfg(feature = "appearance-events")]
pub fn read_health_alert_history() -> io::Result<Vec<optimizer_core::health_alerts::Details>> {
    health::read_history()
}

/// Register a payload-free invalidation on the existing Windows UI event loop.
#[cfg(feature = "appearance-events")]
pub fn listen_for_shell_events<T>(
    builder: &mut winit::event_loop::EventLoopBuilder<T>,
    mut notify: impl FnMut(ShellEvent) + 'static,
) {
    use winit::platform::windows::EventLoopBuilderExtWindows;

    let appearance = *APPEARANCE_CHANGED;
    let health_alert = HealthRequest::Finding.message();
    let health_history = HealthRequest::History.message();
    builder.with_msg_hook(move |raw| {
        // Winit passes a pointer to its live, initialized Win32 MSG on this
        // thread. Read it synchronously and retain neither the pointer nor the HWND.
        let msg = unsafe { &*raw.cast::<MSG>() };
        if msg.message == 0 || msg.wParam != 0 || msg.lParam != 0 {
            return false;
        }
        let event = match msg.message {
            message if message == appearance => ShellEvent::AppearanceChanged,
            message if message == health_alert => ShellEvent::Health(HealthRequest::Finding),
            message if message == health_history => ShellEvent::Health(HealthRequest::History),
            _ => return false,
        };
        notify(event);
        true
    });
}

/// Notify other dashboard and monitor windows in the current desktop after a save.
#[cfg(feature = "appearance-events")]
pub fn notify_appearance_changed() {
    let message = *APPEARANCE_CHANGED;
    if message == 0 {
        return;
    }
    for title in [DASHBOARD_TITLE, MONITOR_TITLE_WIDE] {
        let mut window = ptr::null_mut();
        loop {
            // Titles are static and HWNDs are used only by Win32. There are no
            // borrowed payloads. A window can close before PostMessageW succeeds.
            unsafe {
                window = FindWindowExW(ptr::null_mut(), window, ptr::null(), title);
                if window.is_null() {
                    break;
                }
                let mut owner = 0;
                GetWindowThreadProcessId(window, &mut owner);
                if owner != 0 && owner != process::id() {
                    PostMessageW(window, message, 0, 0);
                }
            }
        }
    }
}

pub(crate) fn monitor_window() -> HWND {
    child_window(process::id(), MONITOR_TITLE_WIDE)
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub struct DashboardPlacement {
    bounds: [i32; 4],
    maximized: bool,
    max_position: [i32; 2],
}

pub fn dashboard_placement() -> Option<DashboardPlacement> {
    let window = child_window(process::id(), DASHBOARD_TITLE);
    let placement = read_placement(window)?;
    let rect = placement.rcNormalPosition;
    Some(DashboardPlacement {
        bounds: [rect.left, rect.top, rect.right, rect.bottom],
        maximized: placement.showCmd == SW_SHOWMAXIMIZED as u32,
        max_position: [placement.ptMaxPosition.x, placement.ptMaxPosition.y],
    })
}

pub fn restore_dashboard_placement(saved: DashboardPlacement) {
    let [left, top, right, bottom] = saved.bounds;
    if !right.checked_sub(left).is_some_and(|width| width > 0)
        || !bottom.checked_sub(top).is_some_and(|height| height > 0)
    {
        return;
    }
    let window = child_window(process::id(), DASHBOARD_TITLE);
    if let Some(mut placement) = read_placement(window) {
        let show = if saved.maximized {
            SW_SHOWMAXIMIZED
        } else {
            SW_SHOWNORMAL
        } as u32;
        let rect = placement.rcNormalPosition;
        if [rect.left, rect.top, rect.right, rect.bottom] == saved.bounds
            && placement.showCmd == show
            && [placement.ptMaxPosition.x, placement.ptMaxPosition.y] == saved.max_position
        {
            return;
        }
        placement.flags = 0;
        placement.showCmd = show;
        placement.rcNormalPosition = RECT {
            left,
            top,
            right,
            bottom,
        };
        let [x, y] = saved.max_position;
        placement.ptMaxPosition = POINT { x, y };
        // The live dashboard HWND belongs to this process. Pass workspace coordinates
        // back to their native placement API so Windows can recover off-screen bounds.
        unsafe { SetWindowPlacement(window, &placement) };
    }
}

pub fn monitor_placement() -> Option<[i32; 4]> {
    let window = monitor_window();
    let rect = read_placement(window)?.rcNormalPosition;
    Some([rect.left, rect.top, rect.right, rect.bottom])
}

pub fn restore_monitor_placement([left, top, right, bottom]: [i32; 4]) {
    use windows_sys::Win32::Graphics::Gdi::{MONITOR_DEFAULTTONULL, MonitorFromRect};
    let rect = RECT {
        left,
        top,
        right,
        bottom,
    };
    if !(220..=10_000).contains(&right.saturating_sub(left))
        || !(200..=10_000).contains(&bottom.saturating_sub(top))
    {
        return;
    }
    // WINDOWPLACEMENT uses work-area coordinates. If the saved rectangle no longer
    // reaches a monitor, keep the placement Windows chose when it created the window.
    if unsafe { MonitorFromRect(&rect, MONITOR_DEFAULTTONULL) }.is_null() {
        return;
    }
    let window = monitor_window();
    if let Some(mut placement) = read_placement(window) {
        placement.flags = 0;
        placement.showCmd = SW_SHOWNORMAL as u32;
        placement.rcNormalPosition = rect;
        // The HWND belongs to this process and the placement buffer is initialized.
        unsafe { SetWindowPlacement(window, &placement) };
    }
}

use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowPlacement, WINDOWPLACEMENT};

fn read_placement(window: HWND) -> Option<WINDOWPLACEMENT> {
    if window.is_null() {
        return None;
    }
    // WINDOWPLACEMENT contains integer geometry and its size is passed to Windows.
    let mut placement: WINDOWPLACEMENT = unsafe { std::mem::zeroed() };
    placement.length = size_of::<WINDOWPLACEMENT>() as u32;
    // The HWND has been located in the current process and the out buffer is writable.
    (unsafe { GetWindowPlacement(window, &mut placement) } != 0).then_some(placement)
}

struct TrayWindow {
    handle: HWND,
    icon: NOTIFYICONDATAW,
}

impl TrayWindow {
    fn new() -> io::Result<Self> {
        // This thread creates, dispatches, and destroys the hidden window.
        // The class name and callback have static lifetimes. No Rust state
        // pointer is passed to Windows.
        unsafe {
            let module = GetModuleHandleW(ptr::null());
            if module.is_null() {
                return Err(io::Error::last_os_error());
            }
            let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
            if taskbar_created == 0 {
                return Err(io::Error::last_os_error());
            }
            TASKBAR_CREATED.store(taskbar_created, Ordering::Relaxed);
            let class = WNDCLASSW {
                lpfnWndProc: Some(window_proc),
                hInstance: module,
                lpszClassName: HOST_CLASS,
                ..std::mem::zeroed()
            };
            if RegisterClassW(&class) == 0 {
                return Err(io::Error::last_os_error());
            }
            // A hidden top-level window can receive TaskbarCreated broadcasts.
            let handle = CreateWindowExW(
                0,
                HOST_CLASS,
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                module,
                ptr::null(),
            );
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut icon: NOTIFYICONDATAW = std::mem::zeroed();
            icon.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            icon.hWnd = handle;
            icon.uID = 1;
            icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            icon.uCallbackMessage = ICON_CALLBACK;
            // Windows owns this shared stock icon.
            icon.hIcon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
            for (slot, unit) in icon.szTip.iter_mut().zip(PRODUCT_DIRECTORY.encode_utf16()) {
                *slot = unit;
            }
            Ok(Self { handle, icon })
        }
    }

    fn add_icon(&self) -> bool {
        let mut icon = self.icon;
        icon.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        // The shell reads the record synchronously. Keep the host window live
        // until the icon has been deleted.
        unsafe {
            if Shell_NotifyIconW(NIM_ADD, &icon) == 0 {
                return false;
            }
            if Shell_NotifyIconW(NIM_SETVERSION, &icon) == 0 {
                Shell_NotifyIconW(NIM_DELETE, &icon);
                return false;
            }
            true
        }
    }
}

impl Drop for TrayWindow {
    fn drop(&mut self) {
        // Both calls run on the window's owning thread before the host exits.
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &self.icon);
            DestroyWindow(self.handle);
        }
    }
}

fn run_loop(
    window: &TrayWindow,
    executable: &std::path::Path,
    mut dashboard: Option<Child>,
    job: Option<&OwnedHandle>,
) -> io::Result<()> {
    let mut monitor: Option<Child> = None;
    let mut quitting = false;
    let mut alerts = health::Alerts::open().ok();
    let mut pending_health = None;
    loop {
        for child in [&mut dashboard, &mut monitor] {
            if let Some(process) = child.as_mut()
                && process.try_wait()?.is_some()
            {
                *child = None;
            }
        }
        if quitting && dashboard.is_none() && monitor.is_none() {
            return Ok(());
        }

        if let Some(alerts) = alerts.as_mut().filter(|_| !quitting) {
            alerts.offer(window);
        }
        let mut handles = [ptr::null_mut(); 3];
        let mut count = 0;
        for child in [dashboard.as_ref(), monitor.as_ref()].into_iter().flatten() {
            handles[count] = child.as_raw_handle();
            count += 1;
        }
        let watch_index = alerts
            .as_ref()
            .filter(|_| !quitting)
            .and_then(health::Alerts::watch_handle)
            .map(|watch| {
                let index = count;
                handles[count] = watch;
                count += 1;
                index as u32
            });
        let timeout = alerts
            .as_ref()
            .filter(|_| !quitting)
            .map_or(INFINITE, health::Alerts::wait_ms);
        // All process and change handles stay owned throughout the wait.
        let status = unsafe {
            MsgWaitForMultipleObjectsEx(
                count as u32,
                if count == 0 {
                    ptr::null()
                } else {
                    handles.as_ptr()
                },
                timeout,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            )
        };
        if status == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        if watch_index.is_some_and(|index| status == WAIT_OBJECT_0 + index)
            && let Some(alerts) = alerts.as_mut()
        {
            alerts.changed();
        }

        // PeekMessage initializes this MSG. Dispatch only on the host thread.
        let mut message: MSG = unsafe { std::mem::zeroed() };
        while unsafe { PeekMessageW(&mut message, ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
            match message.message {
                OPEN_DASHBOARD if !quitting => {
                    open_window(executable, &mut dashboard, Window::Dashboard, job)?
                }
                OPEN_MONITOR
                    if !quitting
                        && (message.wParam == 0
                            || dashboard
                                .as_ref()
                                .is_some_and(|child| child.id() as usize == message.wParam)) =>
                {
                    let profile = u32::try_from(message.lParam).unwrap_or_default().min(2);
                    open_window(executable, &mut monitor, Window::Monitor(profile), job)?;
                }
                QUIT | WM_QUIT => {
                    quitting = true;
                    if let Some(alerts) = alerts.as_mut() {
                        alerts.dismiss();
                    }
                    close_window(dashboard.as_ref(), Window::Dashboard);
                    close_window(monitor.as_ref(), Window::Monitor(0));
                }
                DASHBOARD_READY if quitting => {
                    for (child, window) in [
                        (dashboard.as_ref(), Window::Dashboard),
                        (monitor.as_ref(), Window::Monitor(0)),
                    ] {
                        if let Some(child) = child
                            && message.wParam == child.id() as usize
                        {
                            close_window(Some(child), window);
                        }
                    }
                }
                DASHBOARD_READY => {
                    if let Some(request) = pending_health
                        && let Some(child) = dashboard
                            .as_ref()
                            .filter(|child| message.wParam == child.id() as usize)
                        && show_health_request(child, request)
                    {
                        pending_health = None;
                    }
                }
                OPEN_HEALTH_HISTORY | HEALTH_ALERT_EVENT if !quitting => {
                    let request = if message.message == OPEN_HEALTH_HISTORY {
                        HealthRequest::History
                    } else if alerts.as_mut().is_some_and(|alerts| {
                        alerts.event(message.wParam as u16, message.lParam as u32)
                    }) {
                        HealthRequest::Finding
                    } else {
                        continue;
                    };
                    open_window(executable, &mut dashboard, Window::Dashboard, job)?;
                    pending_health = (!dashboard
                        .as_ref()
                        .is_some_and(|child| show_health_request(child, request)))
                    .then_some(request);
                }
                RESTORE_ICON if !quitting => {
                    if let Some(alerts) = alerts.as_mut() {
                        alerts.dismiss();
                    }
                    window.add_icon();
                }
                _ => unsafe {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                },
            }
        }
    }
}

fn show_health_request(child: &Child, request: HealthRequest) -> bool {
    let window = child_window(child.id(), DASHBOARD_TITLE);
    let message = request.message();
    // Send only a payload-free notification to the tracked dashboard child.
    !window.is_null() && message != 0 && unsafe { PostMessageW(window, message, 0, 0) } != 0
}

#[derive(Clone, Copy)]
enum Window {
    Dashboard,
    Monitor(u32),
}

impl Window {
    fn title(self) -> PCWSTR {
        match self {
            Self::Dashboard => DASHBOARD_TITLE,
            Self::Monitor(_) => MONITOR_TITLE_WIDE,
        }
    }
}

fn open_window(
    executable: &std::path::Path,
    child: &mut Option<Child>,
    kind: Window,
    job: Option<&OwnedHandle>,
) -> io::Result<()> {
    if let Some(process) = child.as_mut()
        && process.try_wait()?.is_none()
    {
        let window = child_window(process.id(), kind.title());
        if !window.is_null() {
            // The HWND belongs to the tracked child. Respect Windows'
            // foreground policy, and restore a minimized dashboard first.
            unsafe {
                if IsIconic(window) != 0 {
                    ShowWindowAsync(window, SW_RESTORE);
                }
                SetForegroundWindow(GetLastActivePopup(window));
            }
        }
        return Ok(());
    }
    let mut command = Command::new(executable);
    match kind {
        Window::Dashboard => {
            command.arg(DASHBOARD_ARGUMENT);
        }
        Window::Monitor(profile) => {
            command.arg(MONITOR_ARGUMENT).arg(profile.to_string());
        }
    }
    let process = command.arg(MANAGED_ARGUMENT).spawn()?;
    // The optional job owns descendants during host shutdown. Both handles are live here.
    if let Some(job) = job {
        unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) };
    }
    // Forward foreground permission when the current user interaction grants it.
    unsafe { AllowSetForegroundWindow(process.id()) };
    *child = Some(process);
    Ok(())
}

fn close_window(child: Option<&Child>, kind: Window) {
    if let Some(child) = child {
        let window = child_window(child.id(), kind.title());
        if !window.is_null() {
            // Send a normal close request. The loop waits for the child to exit.
            unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
        }
    }
}

fn child_window(pid: u32, title: PCWSTR) -> HWND {
    let mut window = ptr::null_mut();
    // Enumerate matching top-level titles and accept only the tracked child.
    // Keep the PID output in a live, writable local.
    unsafe {
        loop {
            window = FindWindowExW(ptr::null_mut(), window, ptr::null(), title);
            if window.is_null() {
                return window;
            }
            let mut owner = 0;
            GetWindowThreadProcessId(window, &mut owner);
            if owner == pid {
                return window;
            }
        }
    }
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let command = match message {
        ICON_CALLBACK if (lparam as usize >> 16) as u16 != 1 => {
            let icon = (lparam as usize >> 16) as u16;
            let event = lparam as u16 as u32;
            if matches!(
                event,
                NIN_BALLOONSHOW | NIN_BALLOONHIDE | NIN_BALLOONTIMEOUT | NIN_BALLOONUSERCLICK
            ) {
                // Version 4 supplies a 16-bit icon ID and event. Keep them intact.
                unsafe { PostMessageW(window, HEALTH_ALERT_EVENT, icon as usize, event as isize) };
            }
            return 0;
        }
        ICON_CALLBACK => match lparam as u16 as u32 {
            NIN_SELECT | NIN_KEYSELECT => OPEN_DASHBOARD,
            WM_CONTEXTMENU => {
                // The version 4 shell callback supplies signed screen coordinates.
                let x = wparam as i16 as i32;
                let y = (wparam >> 16) as i16 as i32;
                match show_menu(window, x, y) {
                    MENU_OPEN => OPEN_DASHBOARD,
                    MENU_MONITOR => OPEN_MONITOR,
                    MENU_HEALTH_HISTORY => OPEN_HEALTH_HISTORY,
                    MENU_QUIT => QUIT,
                    _ => return 0,
                }
            }
            _ => return 0,
        },
        WM_CLOSE => QUIT,
        value if value == TASKBAR_CREATED.load(Ordering::Relaxed) => RESTORE_ICON,
        // Unknown messages retain Win32 defaults, including session shutdown.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    };
    // Queue work until the window procedure (including any nested menu) returns.
    unsafe { PostMessageW(window, command, 0, 0) };
    0
}

fn show_menu(window: HWND, x: i32, y: i32) -> usize {
    // Created and destroyed on the host thread. Windows reads static menu
    // strings, and TPM_RETURNCMD returns the selection after the popup closes.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        let mut command = 0;
        if AppendMenuW(menu, MF_STRING, MENU_OPEN, w!("Open dashboard")) != 0
            && AppendMenuW(menu, MF_STRING, MENU_MONITOR, w!("Open telemetry monitor")) != 0
            && AppendMenuW(
                menu,
                MF_STRING,
                MENU_HEALTH_HISTORY,
                w!("Health alert history"),
            ) != 0
            && AppendMenuW(menu, MF_STRING, MENU_QUIT, w!("Quit")) != 0
        {
            SetForegroundWindow(window);
            command = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                x,
                y,
                0,
                window,
                ptr::null(),
            ) as usize;
            PostMessageW(window, WM_NULL, 0, 0);
            // Restore focus to the notification area if the user dismisses the menu.
            if command == 0 {
                let mut icon: NOTIFYICONDATAW = std::mem::zeroed();
                icon.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                icon.hWnd = window;
                icon.uID = 1;
                Shell_NotifyIconW(NIM_SETFOCUS, &icon);
            }
        }
        DestroyMenu(menu);
        command
    }
}
