//! Observe completed publications and route actionable findings through Explorer.

use super::{ICON_CALLBACK, TrayWindow};
use crate::{
    SCAN_RECORD, preferences::device_warning_muted, state_directory, user_state_directory,
};
use optimizer_core::{
    ScanRecord,
    health_alerts::{Finding, Ledger},
};
use std::{
    collections::VecDeque,
    fs, io,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
    },
    System::Threading::INFINITE,
    UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_STATE, NIIF_NOSOUND, NIIF_RESPECT_QUIET_TIME,
        NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_BALLOONHIDE,
        NIN_BALLOONSHOW, NIN_BALLOONTIMEOUT, NIN_BALLOONUSERCLICK, NIS_HIDDEN,
        NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
    },
};

const LEDGER: &str = "health-alerts.json";
const SELECTION: &str = "health-alert-selected.json";

#[cfg(feature = "appearance-events")]
pub(super) fn read_selection() -> io::Result<optimizer_core::health_alerts::Details> {
    optimizer_core::health_alerts::Details::read(&user_state_directory()?.join(SELECTION))
}

#[cfg(feature = "appearance-events")]
pub(super) fn read_history() -> io::Result<Vec<optimizer_core::health_alerts::Details>> {
    match Ledger::read(&user_state_directory()?.join(LEDGER)) {
        Ok(ledger) => Ok(ledger.recent_alerts()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

struct DirectoryChange(HANDLE);

impl DirectoryChange {
    fn new(path: &Path, filter: u32) -> io::Result<Self> {
        let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        // Windows reads the NUL-terminated path during this call. The returned change
        // handle is owned by this object and has its own close API.
        let handle = unsafe { FindFirstChangeNotificationW(path.as_ptr(), 0, filter) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn rearm(&self) -> bool {
        // The handle remains open and all waits and rearms happen on the host thread.
        unsafe { FindNextChangeNotification(self.0) != 0 }
    }
}

impl Drop for DirectoryChange {
    fn drop(&mut self) {
        // No outstanding wait remains on the host thread.
        unsafe { FindCloseChangeNotification(self.0) };
    }
}

struct Seen {
    ledger: Ledger,
    baseline: bool,
}

pub(super) struct Alerts {
    root: PathBuf,
    user_root: PathBuf,
    watch: Option<DirectoryChange>,
    watching_parent: bool,
    seen: Seen,
    stamp: Option<(SystemTime, u64)>,
    pending: VecDeque<Finding>,
    active: Option<Notice>,
    last_id: u16,
}

impl Alerts {
    pub fn open() -> io::Result<Self> {
        Self::with_paths(state_directory()?, user_state_directory()?)
    }

    fn with_paths(root: PathBuf, user_root: PathBuf) -> io::Result<Self> {
        let seen = match Ledger::read(&user_root.join(LEDGER)) {
            Ok(ledger) => Seen {
                ledger,
                baseline: false,
            },
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                Seen {
                    ledger: Ledger::default(),
                    baseline: true,
                }
            }
            Err(error) => return Err(error),
        };
        let mut service = Self {
            watching_parent: false,
            root,
            user_root,
            watch: None,
            seen,
            stamp: None,
            pending: VecDeque::new(),
            active: None,
            last_id: 1,
        };
        service.watch_directory()?;
        service.read_publication();
        Ok(service)
    }

    fn watch_directory(&mut self) -> io::Result<()> {
        match DirectoryChange::new(
            &self.root,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
        ) {
            Ok(watch) => {
                self.watch = Some(watch);
                self.watching_parent = false;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent = self.root.parent().ok_or(error)?;
                if !self.watching_parent {
                    self.watch = Some(DirectoryChange::new(parent, FILE_NOTIFY_CHANGE_DIR_NAME)?);
                    self.watching_parent = true;
                    // Close the race where the directory appeared before the parent watch.
                    if let Ok(watch) = DirectoryChange::new(
                        &self.root,
                        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                    ) {
                        self.watch = Some(watch);
                        self.watching_parent = false;
                    }
                }
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    pub fn watch_handle(&self) -> Option<HANDLE> {
        self.watch.as_ref().map(|watch| watch.0)
    }

    pub fn changed(&mut self) {
        if self.watch.as_ref().is_some_and(|watch| !watch.rearm()) {
            self.watch = None;
            self.watching_parent = false;
        }
        if (self.watching_parent || self.watch.is_none()) && self.watch_directory().is_err() {
            return;
        }
        self.read_publication();
    }

    fn read_publication(&mut self) {
        let path = self.root.join(SCAN_RECORD);
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.seen.baseline => {
                // Remember that there was no prior completed scan, even if the host
                // exits before the first scan finishes.
                if self.save_ledger(&self.seen.ledger).is_ok() {
                    self.seen.baseline = false;
                }
                return;
            }
            Err(_) => return,
        };
        let Ok(modified) = metadata.modified() else {
            return;
        };
        let stamp = (modified, metadata.len());
        if self.stamp == Some(stamp) {
            return;
        }
        let Ok(scan) = ScanRecord::read(&path) else {
            return;
        };
        let mut ledger = self.seen.ledger.clone();
        if let Some(mut findings) = ledger.observe(&scan, self.seen.baseline) {
            findings.retain(alert_allowed);
            ledger.record_alerts(&findings);
            if self.save_ledger(&ledger).is_err() {
                return;
            }
            self.seen = Seen {
                ledger,
                baseline: false,
            };
            self.pending
                .retain(|finding| self.seen.ledger.still_active(finding));
            self.pending.extend(findings);
        }
        self.stamp = Some(stamp);
    }

    fn save_ledger(&self, ledger: &Ledger) -> io::Result<()> {
        fs::create_dir_all(&self.user_root)?;
        ledger.save(&self.user_root.join(LEDGER))
    }

    pub fn offer(&mut self, window: &TrayWindow) {
        if self
            .active
            .as_ref()
            .is_some_and(|notice| notice.deadline <= Instant::now())
        {
            self.active = None;
        }
        while self.active.is_none()
            && let Some(finding) = self.pending.pop_front()
        {
            if !alert_allowed(&finding) {
                continue;
            }
            let Some(id) = self.last_id.checked_add(1) else {
                self.pending.clear();
                break;
            };
            self.last_id = id;
            self.active = Notice::show(window, id, finding);
        }
    }

    pub fn wait_ms(&self) -> u32 {
        self.active.as_ref().map_or(INFINITE, |notice| {
            notice
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32
                + 1
        })
    }

    pub fn event(&mut self, id: u16, event: u32) -> bool {
        let Some(notice) = self
            .active
            .as_mut()
            .filter(|notice| notice.icon.uID == u32::from(id))
        else {
            return false;
        };
        match event {
            NIN_BALLOONSHOW => notice.deadline = Instant::now() + Duration::from_secs(300),
            NIN_BALLOONHIDE | NIN_BALLOONTIMEOUT => self.active = None,
            NIN_BALLOONUSERCLICK => {
                let saved = notice
                    .finding
                    .details
                    .save(&self.user_root.join(SELECTION))
                    .is_ok();
                self.active = None;
                return saved;
            }
            _ => {}
        }
        false
    }

    pub fn dismiss(&mut self) {
        self.active = None;
    }
}

fn alert_allowed(finding: &Finding) -> bool {
    finding
        .device_key()
        .is_none_or(|key| matches!(device_warning_muted(key), Ok(false)))
}

struct Notice {
    icon: NOTIFYICONDATAW,
    finding: Finding,
    deadline: Instant,
}

impl Notice {
    fn show(window: &TrayWindow, id: u16, finding: Finding) -> Option<Self> {
        let mut icon = window.icon;
        icon.uID = u32::from(id);
        icon.uCallbackMessage = ICON_CALLBACK;
        icon.uFlags = NIF_ICON | NIF_MESSAGE | NIF_STATE;
        icon.dwState = NIS_HIDDEN;
        icon.dwStateMask = NIS_HIDDEN;
        icon.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        // The shell reads these initialized records during each call. The parent
        // HWND and shared HICON stay live for the notice on this GUI thread.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &icon) } == 0 {
            return None;
        }
        let mut notice = Self {
            icon,
            finding,
            deadline: Instant::now() + Duration::from_secs(30),
        };
        if unsafe { Shell_NotifyIconW(NIM_SETVERSION, &notice.icon) } == 0 {
            return None;
        }
        notice.icon.uFlags = NIF_INFO;
        notice.icon.dwInfoFlags = NIIF_WARNING | NIIF_NOSOUND | NIIF_RESPECT_QUIET_TIME;
        copy_text(
            &mut notice.icon.szInfoTitle,
            &notice.finding.details.subject,
        );
        copy_text(&mut notice.icon.szInfo, &notice.finding.details.evidence);
        (unsafe { Shell_NotifyIconW(NIM_MODIFY, &notice.icon) } != 0).then_some(notice)
    }
}

impl Drop for Notice {
    fn drop(&mut self) {
        // Only the identity fields are used for deletion. The owner HWND is still live.
        self.icon.uFlags = 0;
        unsafe { Shell_NotifyIconW(NIM_DELETE, &self.icon) };
    }
}

fn copy_text(out: &mut [u16], message: &str) {
    let mut position = 0;
    for character in message.chars().filter(|ch| !ch.is_control()) {
        if position + character.len_utf16() >= out.len() {
            break;
        }
        position += character.encode_utf16(&mut out[position..]).len();
    }
    out[position] = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use optimizer_core::Health;
    use std::{ptr, thread};
    use windows_sys::Win32::{
        Foundation::WAIT_OBJECT_0,
        System::Threading::WaitForSingleObject,
        UI::WindowsAndMessaging::{DispatchMessageW, MSG, PM_REMOVE, PeekMessageW},
    };

    #[test]
    #[ignore = "displays one fixture notification on an interactive Windows desktop"]
    fn explorer_displays_health_alert() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let path = std::env::temp_dir().join(format!(
            "optimizer-tray-alert-fixture-{}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let fixture = Fixture(path);
        let root = fixture.0.join("scan");
        let user = fixture.0.join("user");
        let mut alerts = Alerts::with_paths(root.clone(), user).unwrap();
        fs::create_dir(&root).unwrap();
        let mut scan = ScanRecord::started();
        scan.finish(Health::Repairable, Some(0));
        scan.save(&root.join(SCAN_RECORD)).unwrap();
        // This thread still owns the change handle and bounds the test wait.
        assert_eq!(
            unsafe { WaitForSingleObject(alerts.watch_handle().unwrap(), 3_000) },
            WAIT_OBJECT_0
        );
        alerts.changed();

        let window = TrayWindow::new().unwrap();
        alerts.offer(&window);
        assert!(
            alerts.active.is_some(),
            "Explorer rejected the notification"
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut shown = false;
        while !shown && Instant::now() < deadline {
            // Windows initializes the MSG buffer. Only this thread dispatches its messages.
            unsafe {
                let mut message: MSG = std::mem::zeroed();
                while PeekMessageW(&mut message, ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    if message.message == super::super::HEALTH_ALERT_EVENT
                        && message.wParam == 2
                        && message.lParam as u32 == NIN_BALLOONSHOW
                    {
                        shown = true;
                    } else {
                        DispatchMessageW(&message);
                    }
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        alerts.dismiss();
        assert!(shown, "Explorer did not report showing the notification");
    }
}
