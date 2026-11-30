use super::{Entry, Source, State, TaskInfo};
use crate::schedule::{Apartment, TASK_NAME, local_root};
use std::io;
use windows::{
    Win32::{
        Foundation::VARIANT_BOOL,
        System::TaskScheduler::{
            IExecAction, IRegisteredTask, ITaskDefinition, ITaskFolder, TASK_ACTION_COM_HANDLER,
            TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_ENUM_HIDDEN, TASK_TRIGGER_BOOT,
            TASK_TRIGGER_LOGON, TASK_TRIGGER_TYPE2,
        },
    },
    core::{BSTR, Interface, VARIANT},
};

const MAX_PREVIEW_XML_UNITS: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub struct TaskTarget {
    location: String,
    enabled: bool,
}

impl TaskTarget {
    pub(super) fn new(location: String, enabled: bool) -> Self {
        Self { location, enabled }
    }

    pub fn location(&self) -> &str {
        &self.location
    }

    pub fn enables(&self) -> bool {
        self.enabled
    }

    pub fn prepare(self) -> io::Result<TaskChange> {
        // The apartment and all Scheduler interfaces are confined to this job thread.
        let _apartment = Apartment::initialize().map_err(task_error)?;
        let task = open_task(&self.location)?;
        let original_xml = task_xml(&task)?;
        let (entry, _) = read_task(&task).map_err(task_error)?;
        let entry = entry
            .filter(|entry| {
                entry.task_target().is_some_and(|target| {
                    target.enabled == self.enabled && target.location == self.location
                })
            })
            .ok_or_else(task_changed)?;
        if task_xml(&task)? != original_xml {
            return Err(task_changed());
        }
        Ok(TaskChange {
            entry,
            original_xml,
            target: self,
        })
    }
}

pub struct TaskChange {
    pub entry: Entry,
    original_xml: Vec<u16>,
    target: TaskTarget,
}

impl TaskChange {
    pub fn enables(&self) -> bool {
        self.target.enabled
    }

    pub fn apply(self) -> io::Result<TaskTarget> {
        let _apartment = Apartment::initialize().map_err(task_error)?;
        let task = open_task(&self.target.location)?;
        if task_xml(&task)? != self.original_xml || task_enabled(&task)? == self.target.enabled {
            return Err(task_changed());
        }
        let enabled = if self.target.enabled {
            VARIANT_BOOL(-1)
        } else {
            VARIANT_BOOL(0)
        };
        // The COM interface is local to this initialized apartment and receives
        // a Boolean by value. Only the task's enabled property is written.
        unsafe { task.SetEnabled(enabled) }.map_err(task_error)?;
        if task_enabled(&task).ok() != Some(self.target.enabled) {
            return Err(io::Error::other(
                "Windows accepted the change, but the new state could not be verified.",
            ));
        }
        Ok(TaskTarget::new(self.target.location, !self.target.enabled))
    }
}

fn managed_location(location: &str) -> bool {
    let Some((folder, name)) = location.rsplit_once('\\') else {
        return false;
    };
    location.starts_with('\\')
        && !name.is_empty()
        && !matches!(name, "." | "..")
        && !folder
            .split('\\')
            .skip(1)
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
        && !location.contains(['\0', '/'])
        && !location.to_ascii_lowercase().starts_with(r"\microsoft\")
        && !name.eq_ignore_ascii_case(TASK_NAME)
}

fn open_task(location: &str) -> io::Result<IRegisteredTask> {
    if !managed_location(location) {
        return Err(io::Error::other(
            "This task is managed through Windows Task Scheduler.",
        ));
    }
    let (folder, name) = location.rsplit_once('\\').ok_or_else(task_changed)?;
    let root = local_root().map_err(task_error)?;
    // Both BSTRs are alive for the calls, and the interfaces remain in the
    // current local Scheduler apartment and use the caller's permissions.
    unsafe {
        let folder = if folder.is_empty() {
            root
        } else {
            root.GetFolder(&BSTR::from(folder)).map_err(task_error)?
        };
        folder.GetTask(&BSTR::from(name)).map_err(task_error)
    }
}

fn task_xml(task: &IRegisteredTask) -> io::Result<Vec<u16>> {
    // COM returns an owned BSTR in the initialized Scheduler apartment.
    let xml = unsafe { task.Xml() }.map_err(task_error)?;
    if xml.len() > MAX_PREVIEW_XML_UNITS {
        return Err(io::Error::other(
            "This task definition is too large to review safely.",
        ));
    }
    Ok(xml.as_wide().to_vec())
}

fn task_enabled(task: &IRegisteredTask) -> io::Result<bool> {
    // The live interface belongs to the caller's initialized apartment.
    unsafe { task.Enabled() }
        .map(|flag| flag.0 != 0)
        .map_err(task_error)
}

fn task_error(error: windows::core::Error) -> io::Error {
    if error.code().0 as u32 == 0x8007_0005 {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows denied permission for this task.",
        )
    } else {
        io::Error::other(error)
    }
}

fn task_changed() -> io::Error {
    io::Error::other("The task changed. Refresh entries and review it again.")
}

pub(super) fn collect(entries: &mut Vec<Entry>) -> io::Result<bool> {
    // COM initializes on the one-shot job thread. All folder and task interfaces
    // are read and released here before the guard uninitializes the apartment.
    let _apartment = Apartment::initialize().map_err(io::Error::other)?;
    let mut pending = vec![local_root().map_err(io::Error::other)?];
    let mut complete = true;
    while let Some(folder) = pending.pop() {
        complete &= read_tasks(&folder, entries).unwrap_or(false);
        // The current folder and temporary collection stay in the live apartment.
        let folders = unsafe {
            folder
                .GetFolders(0)
                .and_then(|folders| Ok((folders.Count()?, folders)))
        };
        match folders {
            Ok((count, folders)) => {
                for index in 1..=count {
                    // The one-based index variant stays live through the COM call.
                    match unsafe { folders.get_Item(&VARIANT::from(index)) } {
                        Ok(child) => pending.push(child),
                        Err(_) => complete = false,
                    }
                }
            }
            Err(_) => complete = false,
        }
    }
    Ok(complete)
}

fn read_tasks(folder: &ITaskFolder, entries: &mut Vec<Entry>) -> windows::core::Result<bool> {
    // The task collection is obtained in the same initialized apartment as its folder.
    let (tasks, count) = unsafe {
        let tasks = folder.GetTasks(TASK_ENUM_HIDDEN.0)?;
        let count = tasks.Count()?;
        (tasks, count)
    };
    let mut complete = true;
    for index in 1..=count {
        // The one-based index variant stays live through the COM call.
        let task = unsafe { tasks.get_Item(&VARIANT::from(index)) };
        match task.and_then(|task| read_task(&task)) {
            Ok((entry, known)) => {
                entries.extend(entry);
                complete &= known;
            }
            Err(_) => complete = false,
        }
    }
    Ok(complete)
}

fn read_task(task: &IRegisteredTask) -> windows::core::Result<(Option<Entry>, bool)> {
    // The task and definition stay in the current apartment, and every out-parameter
    // below has a separately initialized writable slot for the duration of its call.
    let (definition, triggers, count) = unsafe {
        let definition = task.Definition()?;
        let triggers = definition.Triggers()?;
        let mut count = 0;
        triggers.Count(&mut count)?;
        (definition, triggers, count)
    };
    let mut boot = false;
    let mut logon = false;
    let mut enabled = false;
    let mut complete = true;
    for index in 1..=count {
        let mut kind = TASK_TRIGGER_TYPE2::default();
        // One-based index from Count. Both COM interfaces are live in this apartment.
        let trigger = unsafe {
            triggers.get_Item(index).and_then(|trigger| {
                trigger.Type(&mut kind)?;
                Ok(trigger)
            })
        };
        let Ok(trigger) = trigger else {
            complete = false;
            continue;
        };
        boot |= kind == TASK_TRIGGER_BOOT;
        logon |= kind == TASK_TRIGGER_LOGON;
        if matches!(kind, TASK_TRIGGER_BOOT | TASK_TRIGGER_LOGON) {
            let mut flag = VARIANT_BOOL(0);
            // The output BOOL stays writable and the trigger is apartment-local.
            match unsafe { trigger.Enabled(&mut flag) } {
                Ok(()) => enabled |= flag.0 != 0,
                Err(_) => complete = false,
            }
        }
    }
    let trigger = match (boot, logon) {
        (true, true) => "Boot and sign-in triggers",
        (true, false) => "Boot trigger",
        (false, true) => "Sign-in trigger",
        (false, false) => return Ok((None, complete)),
    };
    // These read-only properties return owned values from the live task.
    let (name, location, task_enabled) = unsafe {
        (
            task.Name()?.to_string(),
            task.Path()?.to_string(),
            task.Enabled().ok(),
        )
    };
    let state = match task_enabled {
        Some(VARIANT_BOOL(0)) => State::Disabled,
        Some(_) if enabled => State::Enabled,
        Some(_) if complete => State::Disabled,
        _ => State::Unavailable,
    };
    let (actions, actions_complete) = read_actions(&definition).unwrap_or_default();
    complete &= task_enabled.is_some() && actions_complete;
    let mut description = BSTR::new();
    // Registration information is apartment-local, and the description is an
    // initialized, writable BSTR slot. Indirect resources remain unresolved.
    let description = unsafe {
        definition
            .RegistrationInfo()
            .and_then(|info| info.Description(&mut description))
    }
    .ok()
    .map(|()| description.to_string())
    .and_then(|description| {
        let text = description.trim();
        (!text.is_empty() && !text.starts_with(['@', '$'])).then(|| {
            text.chars()
                .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
                .take(1_000)
                .collect()
        })
    });
    let task = TaskInfo {
        description,
        enabled: task_enabled.map(|flag| flag.0 != 0),
        startup_trigger_enabled: enabled,
        can_change: complete && enabled && managed_location(&location),
    };
    Ok((
        Some(Entry {
            name,
            source: Source::Task,
            location,
            trigger,
            state,
            actions,
            impact: None,
            task: Some(task),
            executable: None,
        }),
        complete,
    ))
}

fn read_actions(definition: &ITaskDefinition) -> windows::core::Result<(Vec<String>, bool)> {
    let mut count = 0;
    // The collection and writable count stay in this initialized COM apartment.
    let actions = unsafe {
        let actions = definition.Actions()?;
        actions.Count(&mut count)?;
        actions
    };
    let mut texts = Vec::new();
    let mut complete = true;
    for index in 1..=count {
        let mut kind = TASK_ACTION_TYPE::default();
        // The action is read by its one-based index and all output slots live through
        // the synchronous calls. QueryInterface confirms the executable action interface.
        let text = unsafe {
            actions.get_Item(index).and_then(|action| {
                action.Type(&mut kind)?;
                if kind == TASK_ACTION_EXEC {
                    let action = action.cast::<IExecAction>()?;
                    let mut path = BSTR::new();
                    let mut arguments = BSTR::new();
                    action.Path(&mut path)?;
                    action.Arguments(&mut arguments)?;
                    return Ok(if arguments.is_empty() {
                        path.to_string()
                    } else {
                        format!("{path} · Arguments {arguments}")
                    });
                }
                Ok(if kind == TASK_ACTION_COM_HANDLER {
                    "COM handler".into()
                } else {
                    "Other task action".into()
                })
            })
        };
        match text {
            Ok(text) => texts.push(text),
            Err(_) => complete = false,
        }
    }
    Ok((texts, complete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_target_local_app_tasks_only() {
        assert!(managed_location(r"\Example task"));
        assert!(managed_location(r"\Vendor\Example task"));
        assert!(!managed_location(r"\mIcRoSoFt\Windows\Example task"));
        assert!(!managed_location(&format!(r"\{TASK_NAME}")));
        assert!(!managed_location(r"\\computer\Remote task"));
        assert!(!managed_location(r"\Vendor\..\Example task"));
        assert!(!managed_location(r"\Vendor\"));
    }
}
