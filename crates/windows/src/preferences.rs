//! Unelevated dashboard preferences for the signed-in Windows user.

use optimizer_core::DeviceProblemKey;
use std::{fmt::Write, io, mem, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::{
        HKEY_CURRENT_USER, REG_DWORD, RRF_RT_REG_DWORD, RegDeleteKeyValueW, RegGetValueW,
        RegSetKeyValueW,
    },
};

const MUTES: &str = r"Software\TE Windows Optimizer\DeviceWarningMutes";
const MUTED: u32 = 1;

pub fn device_warning_muted(key: DeviceProblemKey) -> io::Result<bool> {
    warning_muted(MUTES, key)
}

pub fn set_device_warning_muted(key: DeviceProblemKey, muted: bool) -> io::Result<()> {
    set_warning_muted(MUTES, key, muted)
}

fn value_name(key: DeviceProblemKey) -> Vec<u16> {
    let mut name = String::with_capacity(73);
    for byte in key.device_hash {
        let _ = write!(name, "{byte:02x}");
    }
    let _ = write!(name, "-{:08x}", key.code);
    name.encode_utf16().chain([0]).collect()
}

fn warning_muted(subkey: &str, key: DeviceProblemKey) -> io::Result<bool> {
    let subkey: Vec<u16> = subkey.encode_utf16().chain([0]).collect();
    let name = value_name(key);
    let mut value = 0_u32;
    let mut size = mem::size_of_val(&value) as u32;
    // The subkey and value name are live NUL-terminated strings. The buffers
    // match the DWORD size and stay writable through the call.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            ptr::from_mut(&mut value).cast(),
            &mut size,
        )
    };
    match status {
        ERROR_SUCCESS => Ok(size as usize == mem::size_of_val(&value) && value == MUTED),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn set_warning_muted(subkey: &str, key: DeviceProblemKey, muted: bool) -> io::Result<()> {
    let subkey: Vec<u16> = subkey.encode_utf16().chain([0]).collect();
    let name = value_name(key);
    let value = MUTED;
    // Both registry calls consume the live NUL-terminated strings synchronously.
    // The DWORD setter reads only the bytes of the local value.
    let status = unsafe {
        if muted {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                name.as_ptr(),
                REG_DWORD,
                ptr::from_ref(&value).cast(),
                mem::size_of_val(&value) as u32,
            )
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, subkey.as_ptr(), name.as_ptr())
        }
    };
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND if !muted => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::RegDeleteKeyW;

    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            let path: Vec<u16> = self.0.encode_utf16().chain([0]).collect();
            // The test owns this unique leaf. No other registry key is changed.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()) };
        }
    }

    #[test]
    fn native_preference_round_trip_is_scoped_to_a_device_and_problem_code() {
        let test_key = TestKey(format!(
            r"Software\TE Windows Optimizer test {}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
        ));
        let subkey = &test_key.0;
        let key = DeviceProblemKey {
            device_hash: [123; 32],
            code: 22,
        };
        let other_code = DeviceProblemKey { code: 43, ..key };
        let mut other_device = key;
        other_device.device_hash[31] = 124;
        assert!(!warning_muted(subkey, key).unwrap());
        set_warning_muted(subkey, key, true).unwrap();
        assert!(warning_muted(subkey, key).unwrap());
        assert!(!warning_muted(subkey, other_code).unwrap());
        assert!(!warning_muted(subkey, other_device).unwrap());
        set_warning_muted(subkey, other_device, true).unwrap();
        set_warning_muted(subkey, key, false).unwrap();
        assert!(!warning_muted(subkey, key).unwrap());
        assert!(warning_muted(subkey, other_device).unwrap());
    }
}
