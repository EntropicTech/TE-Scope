//! Read-only status of the fixed local optimizer task.

use std::io;
use time::{Date, Month, PrimitiveDateTime, Time};
use windows::{
    Win32::{
        Foundation::{SYSTEMTIME, VARIANT_BOOL},
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
            TaskScheduler::{
                IRegisteredTask, ITaskFolder, ITaskService, TASK_STATE_DISABLED, TASK_STATE_QUEUED,
                TASK_STATE_READY, TASK_STATE_RUNNING, TaskScheduler,
            },
            Variant::VariantTimeToSystemTime,
        },
    },
    core::{BSTR, VARIANT},
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

pub(crate) const TASK_NAME: &str = "TE Windows Optimizer Read-Only Scan";
const FILE_NOT_FOUND: u32 = 0x8007_0002;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Disabled,
    Queued,
    Ready,
    Running,
    Unknown,
}

#[derive(Debug)]
pub struct ScheduledScan {
    pub state: TaskState,
    pub next_local_start: Option<PrimitiveDateTime>,
    pub enabled_triggers: Option<bool>,
    pub requires_ac: Option<bool>,
    pub requires_idle: Option<bool>,
    pub on_battery: Option<bool>,
}

pub fn read() -> io::Result<Option<ScheduledScan>> {
    read_named(TASK_NAME).map_err(|error| {
        if error.code().0 as u32 == 0x8007_0005 {
            io::Error::new(io::ErrorKind::PermissionDenied, error)
        } else {
            io::Error::other(error)
        }
    })
}

fn read_named(name: &str) -> windows::core::Result<Option<ScheduledScan>> {
    // This thread owns its COM initialization. The guard outlives all returned
    // interfaces, which are called and released on this same thread.
    let _apartment = Apartment::initialize()?;
    let root = local_root()?;
    // The initialized apartment owns the folder and task interfaces. The BSTR lives through the call.
    let task = unsafe {
        match root.GetTask(&BSTR::from(name)) {
            Ok(task) => task,
            Err(error) if error.code().0 as u32 == FILE_NOT_FOUND => return Ok(None),
            Err(error) => return Err(error),
        }
    };
    Ok(Some(inspect(&task)))
}

pub(crate) fn local_root() -> windows::core::Result<ITaskFolder> {
    let empty = VARIANT::default();
    // Callers own COM initialization on this thread. Empty parameter variants select
    // the local scheduler and current security context. They remain live through Connect.
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        service.Connect(&empty, &empty, &empty, &empty)?;
        service.GetFolder(&BSTR::from("\\"))
    }
}

fn inspect(task: &IRegisteredTask) -> ScheduledScan {
    // All interfaces remain in the initialized apartment. The settings getters
    // receive pointers to writable local VARIANT_BOOL values.
    unsafe {
        let state = match task.State().ok() {
            Some(TASK_STATE_RUNNING) => TaskState::Running,
            Some(TASK_STATE_QUEUED) => TaskState::Queued,
            Some(TASK_STATE_DISABLED) => TaskState::Disabled,
            Some(TASK_STATE_READY) => TaskState::Ready,
            _ => TaskState::Unknown,
        };
        let definition = task.Definition().ok();
        let (requires_ac, requires_idle) = definition
            .as_ref()
            .and_then(|definition| definition.Settings().ok())
            .map_or((None, None), |settings| {
                let mut ac = VARIANT_BOOL(0);
                let mut idle = VARIANT_BOOL(0);
                (
                    settings
                        .DisallowStartIfOnBatteries(&mut ac)
                        .ok()
                        .map(|_| ac.0 != 0),
                    settings.RunOnlyIfIdle(&mut idle).ok().map(|_| idle.0 != 0),
                )
            });
        let triggers = definition
            .and_then(|definition| definition.Triggers().ok())
            .and_then(|triggers| {
                let mut count = 0;
                triggers.Count(&mut count).ok()?;
                if !(0..=48).contains(&count) {
                    return None;
                }
                let mut enabled = 0;
                for index in 1..=count {
                    let trigger = triggers.get_Item(index).ok()?;
                    let mut value = VARIANT_BOOL(0);
                    trigger.Enabled(&mut value).ok()?;
                    enabled += i32::from(value.0 != 0);
                }
                Some((enabled, count))
            });
        // Windows can include disabled triggers in NextRunTime. Only report a
        // timestamp when every trigger was read and enabled.
        let next_local_start = if state != TaskState::Disabled
            && triggers.is_some_and(|(enabled, total)| enabled > 0 && enabled == total)
        {
            task.NextRunTime().ok().and_then(local_date)
        } else {
            None
        };
        ScheduledScan {
            state,
            next_local_start,
            enabled_triggers: triggers.map(|(enabled, _)| enabled > 0),
            requires_ac,
            requires_idle,
            on_battery: (requires_ac == Some(true)).then(ac_offline).flatten(),
        }
    }
}

fn local_date(value: f64) -> Option<PrimitiveDateTime> {
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let mut local = SYSTEMTIME::default();
    // The live SYSTEMTIME buffer is writable. OLE converts the scheduler's
    // local DATE without assigning a time zone or guessing a UTC offset.
    if unsafe { VariantTimeToSystemTime(value, &mut local) } == 0 {
        return None;
    }
    let month = Month::try_from(u8::try_from(local.wMonth).ok()?).ok()?;
    let date =
        Date::from_calendar_date(local.wYear.into(), month, u8::try_from(local.wDay).ok()?).ok()?;
    let time = Time::from_hms(
        u8::try_from(local.wHour).ok()?,
        u8::try_from(local.wMinute).ok()?,
        u8::try_from(local.wSecond).ok()?,
    )
    .ok()?;
    Some(PrimitiveDateTime::new(date, time))
}

fn ac_offline() -> Option<bool> {
    // This C structure has only integer fields. The call initializes a live,
    // writable buffer, and the result is only used when the call succeeded.
    let mut status: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { GetSystemPowerStatus(&mut status) } == 0 {
        return None;
    }
    match status.ACLineStatus {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

pub(crate) struct Apartment;

impl Apartment {
    pub(crate) fn initialize() -> windows::core::Result<Self> {
        // Null is the reserved initialization argument. Both S_OK and S_FALSE
        // require a matching uninitialize on the same thread.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // Only constructed after successful initialization. Never moved to
        // another thread, and dropped after the scheduler interfaces.
        unsafe { CoUninitialize() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automation_date_preserves_local_calendar_time_and_rejects_empty_dates() {
        let date = local_date(45_000.125).unwrap();
        assert_eq!(date.to_string(), "2023-03-15 3:00:00.0");
        assert!(local_date(0.0).is_none());
        assert!(local_date(f64::NAN).is_none());
    }

    #[test]
    #[ignore = "Reads a separately registered, unelevated Windows task fixture"]
    fn native_schedule_status() {
        let task_name = std::env::var("TE_OPTIMIZER_SCHEDULE_FIXTURE").expect("fixture task name");
        let task = read_named(&task_name)
            .expect("read scheduler")
            .expect("fixture exists");
        assert_eq!(task.state, TaskState::Ready);
        assert_eq!(task.enabled_triggers, Some(true));
        assert_eq!(task.requires_ac, Some(true));
        assert_eq!(task.requires_idle, Some(true));
        assert!(task.next_local_start.is_some());
        assert!(
            read_named(&format!("{task_name}-missing"))
                .unwrap()
                .is_none()
        );
        println!("Observed schedule: {task:?}");
    }
}
