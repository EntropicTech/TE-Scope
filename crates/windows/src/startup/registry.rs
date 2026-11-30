use super::{Coverage, Entry, Source, SourceReport, State, command_executable, inventory_coverage};
use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::*,
};

const BASE: &str = r"Software\Microsoft\Windows\CurrentVersion";
const MAX_VALUE_NAME: usize = 16_384;
// Windows process command lines fit in at most 32,767 UTF-16 units including the terminator.
const MAX_COMMAND_BYTES: u32 = 65_534;

pub(super) fn collect(entries: &mut Vec<Entry>, sources: &mut Vec<SourceReport>) {
    // HKCU\Software is shared across WOW64. HKLM\Software has separate views.
    for (hive, scope, view, label) in [
        (HKEY_CURRENT_USER, "HKCU", KEY_WOW64_64KEY, ""),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            KEY_WOW64_64KEY,
            " · 64-bit view",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            KEY_WOW64_32KEY,
            " · 32-bit view",
        ),
    ] {
        for once in [false, true] {
            let key = format!("{BASE}\\{}", if once { "RunOnce" } else { "Run" });
            let location = format!("{scope}\\{key}{label}");
            let before = entries.len();
            let context = RunKey {
                hive,
                view,
                once,
                location: &location,
            };
            let mut coverage = inventory_coverage(read_run(&context, &key, entries));
            if entries.len() > before && matches!(coverage, Coverage::Unavailable(_)) {
                coverage = Coverage::Partial;
            }
            sources.push(SourceReport {
                location,
                count: entries.len() - before,
                coverage,
            });
        }
    }
}

struct RunKey<'a> {
    hive: HKEY,
    view: u32,
    once: bool,
    location: &'a str,
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // A successful RegOpenKeyExW created this handle and this is its sole owner.
        unsafe { RegCloseKey(self.0) };
    }
}

fn read_run(context: &RunKey<'_>, path: &str, entries: &mut Vec<Entry>) -> io::Result<bool> {
    let key = wide(path);
    let mut handle = ptr::null_mut();
    // The UTF-16 key and writable handle slot live for the call. Request only value-query access.
    let status = unsafe {
        RegOpenKeyExW(
            context.hive,
            key.as_ptr(),
            0,
            KEY_QUERY_VALUE | context.view,
            &mut handle,
        )
    };
    if missing(status) {
        return Ok(true);
    }
    check(status)?;
    let handle = Key(handle);
    let mut name = vec![0_u16; MAX_VALUE_NAME];
    let mut complete = true;
    for index in 0..=u32::MAX {
        let mut units = name.len() as u32;
        let mut kind = 0;
        // The fixed-size name buffer fits the registry's maximum name. No value bytes
        // are requested here. The type and name length outputs are writable.
        let status = unsafe {
            RegEnumValueW(
                handle.0,
                index,
                name.as_mut_ptr(),
                &mut units,
                ptr::null(),
                &mut kind,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            return Ok(complete);
        }
        check(status)?;
        if !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
            continue;
        }
        let units = units as usize;
        if units >= name.len() {
            complete = false;
            continue;
        }
        name[units] = 0;
        let value_name = &name[..=units];
        let action = command(handle.0, value_name);
        complete &= action.is_ok();
        let action = action.ok();
        let (state, known) = if context.once {
            (State::Configured, true)
        } else {
            let leaf = if context.view == KEY_WOW64_32KEY {
                "Run32"
            } else {
                "Run"
            };
            approval(context.hive, leaf, value_name)
        };
        complete &= known;
        let trigger = match (context.hive == HKEY_CURRENT_USER, context.once) {
            (true, true) => "Current user · next sign-in",
            (true, false) => "Current user · sign-in",
            (false, true) => "Administrator · next sign-in after restart",
            (false, false) => "All users · sign-in",
        };
        entries.push(Entry {
            name: if units == 0 {
                "(Default value)".into()
            } else {
                String::from_utf16_lossy(&name[..units])
            },
            source: Source::Registry,
            location: context.location.to_owned(),
            trigger,
            state,
            executable: action.as_deref().and_then(command_executable),
            actions: action.into_iter().collect(),
            impact: None,
            task: None,
        });
    }
    Ok(false)
}

fn command(key: HKEY, name: &[u16]) -> io::Result<String> {
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    let mut bytes = 0;
    // The caller keeps the live query handle and terminated name through both calls.
    // Request the size before allocating and preserve REG_EXPAND_SZ as configured.
    check(unsafe {
        RegGetValueW(
            key,
            ptr::null(),
            name.as_ptr(),
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes,
        )
    })?;
    if !(2..=MAX_COMMAND_BYTES).contains(&bytes) || bytes % 2 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid startup command size",
        ));
    }
    let mut data = vec![0_u16; bytes as usize / 2];
    // The allocated buffer is writable for the input byte count. Windows can report
    // ERROR_MORE_DATA if the value changed after the size query.
    check(unsafe {
        RegGetValueW(
            key,
            ptr::null(),
            name.as_ptr(),
            flags,
            ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut bytes,
        )
    })?;
    let units = data
        .get(..bytes as usize / 2)
        .ok_or(io::ErrorKind::InvalidData)?;
    let (last, text) = units.split_last().ok_or(io::ErrorKind::InvalidData)?;
    if *last != 0 || text.is_empty() || text.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid startup command text",
        ));
    }
    String::from_utf16(text).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub(super) fn folder_state(common: bool, name: &OsStr) -> (State, bool) {
    let hive = if common {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let name: Vec<u16> = name.encode_wide().chain([0]).collect();
    approval(hive, "StartupFolder", &name)
}

fn approval(hive: HKEY, leaf: &str, name: &[u16]) -> (State, bool) {
    let path = wide(&format!(r"{BASE}\Explorer\StartupApproved\{leaf}"));
    let mut value = [0_u8; 12];
    let mut bytes = value.len() as u32;
    // Read only the same-scope named value in Explorer's native registry view.
    // Both input strings are terminated and the data buffer is exactly 12 bytes.
    let status = unsafe {
        RegGetValueW(
            hive,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY,
            ptr::null_mut(),
            value.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    let state = if missing(status) {
        State::Configured
    } else if status == ERROR_SUCCESS && bytes as usize == value.len() {
        approval_state(value, hive == HKEY_CURRENT_USER && leaf == "StartupFolder")
    } else {
        State::Unavailable
    };
    (state, state != State::Unavailable)
}

fn approval_state(value: [u8; 12], current_user_startup_folder: bool) -> State {
    // Explorer's binary layout is not a documented contract. Recognize only
    // the known 12-byte records, with a timestamp for the disabled forms.
    match (&value[..4], value[4..].iter().all(|&byte| byte == 0)) {
        ([2 | 6, 0, 0, 0], true) => State::Enabled,
        ([3 | 7, 0, 0, 0], false) => State::Disabled,
        // On Windows 11 build 26300, Settings wrote these forms while
        // switching a current-user Startup folder shortcut on and off.
        ([0, 0, 0, 0], true) if current_user_startup_folder => State::Enabled,
        ([1, 0, 0, 0], false) if current_user_startup_folder => State::Disabled,
        _ => State::Unavailable,
    }
}

fn check(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn missing(status: u32) -> bool {
    matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrecognized_approval_records_preserve_uncertainty() {
        let mut record = [0; 12];
        assert_eq!(approval_state(record, false), State::Unavailable);
        record[0] = 2;
        assert_eq!(approval_state(record, false), State::Enabled);
        record[0] = 7;
        assert_eq!(approval_state(record, false), State::Unavailable);
        record[11] = 1;
        assert_eq!(approval_state(record, false), State::Disabled);
        record[1] = 1;
        assert_eq!(approval_state(record, false), State::Unavailable);
    }

    #[test]
    fn settings_switch_uses_zero_and_one_for_a_current_user_startup_folder_shortcut() {
        let mut record = [0; 12];
        assert_eq!(approval_state(record, true), State::Enabled);
        assert_eq!(approval_state(record, false), State::Unavailable);
        record[0] = 1;
        assert_eq!(approval_state(record, true), State::Unavailable);
        record[11] = 1;
        assert_eq!(approval_state(record, true), State::Disabled);
        assert_eq!(approval_state(record, false), State::Unavailable);
        record[0] = 0;
        assert_eq!(approval_state(record, true), State::Unavailable);
    }
}
