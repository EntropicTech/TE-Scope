use crate::PhysicalMemory;
use optimizer_core::{ProfileVolume, SystemProfile};
use std::{mem::MaybeUninit, ptr};
use time::OffsetDateTime;
use windows_sys::{
    Win32::{
        Foundation::ERROR_SUCCESS,
        Storage::FileSystem::{
            GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
        },
        System::{
            Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW},
            SystemInformation::{
                FirmwareTypeBios, FirmwareTypeUefi, FirmwareTypeUnknown, GetFirmwareType,
                GetNativeSystemInfo, GetPhysicallyInstalledSystemMemory, GetTickCount64,
                PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
                PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
            },
            Threading::{ALL_PROCESSOR_GROUPS, GetActiveProcessorCount},
            WindowsProgramming::DRIVE_FIXED,
        },
    },
    core::PCWSTR,
    w,
};

const WINDOWS_VERSION: PCWSTR = w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
const BIOS: PCWSTR = w!(r"HARDWARE\DESCRIPTION\System\BIOS");
const CPU: PCWSTR = w!(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
const SECURE_BOOT: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
const STRING_LIMIT: usize = 128;

pub fn collect() -> SystemProfile {
    let firmware_mode = firmware_mode();
    let secure_boot = if firmware_mode == Some("UEFI") {
        match registry_dword(SECURE_BOOT, w!("UEFISecureBootEnabled")) {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        }
    } else {
        None
    };
    // Both calls take only scalar inputs and have no pointer or thread-affinity requirements.
    let (logical_processors, uptime_millis) = unsafe {
        (
            GetActiveProcessorCount(ALL_PROCESSOR_GROUPS),
            GetTickCount64(),
        )
    };

    SystemProfile {
        collected_at: OffsetDateTime::now_utc(),
        windows_edition: registry_string(WINDOWS_VERSION, w!("EditionID")),
        windows_release: registry_string(WINDOWS_VERSION, w!("DisplayVersion")),
        windows_build: windows_build(),
        architecture: architecture().map(str::to_owned),
        firmware_mode: firmware_mode.map(str::to_owned),
        bios_vendor: registry_string(BIOS, w!("BIOSVendor")),
        bios_version: registry_string(BIOS, w!("BIOSVersion")),
        bios_date: registry_string(BIOS, w!("BIOSReleaseDate")),
        system_vendor: registry_string(BIOS, w!("SystemManufacturer")),
        system_model: registry_string(BIOS, w!("SystemProductName")),
        board_model: registry_string(BIOS, w!("BaseBoardProduct")),
        cpu_model: registry_string(CPU, w!("ProcessorNameString")),
        secure_boot,
        logical_processors: (logical_processors != 0).then_some(logical_processors),
        installed_memory_bytes: installed_memory_bytes(),
        usable_memory_bytes: PhysicalMemory::read().ok().map(|memory| memory.total_bytes),
        uptime_seconds: Some(uptime_millis / 1000),
        volumes: fixed_volumes(),
    }
}

fn windows_build() -> Option<String> {
    let build = registry_string(WINDOWS_VERSION, w!("CurrentBuildNumber"))?;
    let build: u32 = build.parse().ok()?;
    if let Some(revision) = registry_dword(WINDOWS_VERSION, w!("UBR")) {
        Some(format!("{build}.{revision}"))
    } else {
        Some(build.to_string())
    }
}

fn registry_string(key: PCWSTR, name: PCWSTR) -> Option<String> {
    let mut units = [0_u16; 256];
    let mut bytes = size_of_val(&units) as u32;
    // Private callers supply only static, terminated key and value names. HKLM is a
    // predefined key. `bytes` and the UTF-16 buffer are writable for this synchronous call.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            name,
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            units.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if result != ERROR_SUCCESS || !bytes.is_multiple_of(2) {
        return None;
    }
    sanitize(units.get(..bytes as usize / 2)?)
}

fn registry_dword(key: PCWSTR, name: PCWSTR) -> Option<u32> {
    let mut value = 0_u32;
    let mut bytes = size_of_val(&value) as u32;
    // Private callers supply only static, terminated key and value names. HKLM is a
    // predefined key. The writable outputs are separate, live DWORD-sized values.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            name,
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut bytes,
        )
    };
    (result == ERROR_SUCCESS && bytes as usize == size_of::<u32>()).then_some(value)
}

fn sanitize(units: &[u16]) -> Option<String> {
    let end = units.iter().position(|&unit| unit == 0)?;
    let decoded = String::from_utf16_lossy(&units[..end]);
    let value: String = decoded
        .trim()
        .chars()
        .filter(|&ch| {
            !ch.is_control()
                && !matches!(
                    ch,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{206f}'
                )
        })
        .take(STRING_LIMIT)
        .collect();
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn architecture() -> Option<&'static str> {
    let mut info = MaybeUninit::<SYSTEM_INFO>::uninit();
    // GetNativeSystemInfo initializes SYSTEM_INFO and populates its architecture union
    // member. The buffer lasts through the call, and no returned pointers are dereferenced.
    let architecture = unsafe {
        GetNativeSystemInfo(info.as_mut_ptr());
        info.assume_init()
            .Anonymous
            .Anonymous
            .wProcessorArchitecture
    };
    match architecture {
        PROCESSOR_ARCHITECTURE_AMD64 => Some("x64"),
        PROCESSOR_ARCHITECTURE_ARM64 => Some("ARM64"),
        PROCESSOR_ARCHITECTURE_INTEL => Some("x86"),
        _ => None,
    }
}

fn firmware_mode() -> Option<&'static str> {
    let mut firmware = FirmwareTypeUnknown;
    // The output is writable firmware-type storage for the duration of the call.
    if unsafe { GetFirmwareType(&mut firmware) } == 0 {
        return None;
    }
    if firmware == FirmwareTypeUefi {
        Some("UEFI")
    } else if firmware == FirmwareTypeBios {
        Some("Legacy BIOS")
    } else {
        None
    }
}

fn installed_memory_bytes() -> Option<u64> {
    let mut kilobytes = 0_u64;
    // The output is a writable u64 that stays live during the call.
    if unsafe { GetPhysicallyInstalledSystemMemory(&mut kilobytes) } == 0 {
        return None;
    }
    kilobytes.checked_mul(1024)
}

fn fixed_volumes() -> Option<Vec<ProfileVolume>> {
    // This call takes no pointers and returns the process-visible drive-letter mask.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return None;
    }
    Some(
        (b'A'..=b'Z')
            .filter(|letter| mask & (1 << (letter - b'A')) != 0)
            .filter_map(fixed_volume)
            .collect(),
    )
}

fn fixed_volume(letter: u8) -> Option<ProfileVolume> {
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // The drive root is a live, terminated UTF-16 array.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return None;
    }

    let mut filesystem = [0_u16; 64];
    // The terminated root and bounded writable filesystem buffer remain live. All
    // other outputs are optional and omitted.
    let has_filesystem = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        ) != 0
    };
    let mut free_bytes = 0_u64;
    let mut total_bytes = 0_u64;
    // The terminated root and independent u64 outputs remain live. Both reported
    // values use the caller's view of the volume, which can reflect disk quotas.
    let has_capacity = unsafe {
        GetDiskFreeSpaceExW(
            root.as_ptr(),
            &mut free_bytes,
            &mut total_bytes,
            ptr::null_mut(),
        ) != 0
    };
    Some(ProfileVolume {
        drive: char::from(letter),
        filesystem: if has_filesystem {
            sanitize(&filesystem)
        } else {
            None
        },
        total_bytes: has_capacity.then_some(total_bytes),
        free_bytes: has_capacity.then_some(free_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::{STRING_LIMIT, sanitize};

    #[test]
    fn sanitizes_bounded_firmware_strings() {
        let fixture = " \u{202e}Example\u{0007} Model\u{2069} \0ignored";
        let units: Vec<_> = fixture.encode_utf16().collect();
        assert_eq!(sanitize(&units).as_deref(), Some("Example Model"));
        assert_eq!(sanitize(&[0, u16::from(b'A')]), None);
        assert_eq!(sanitize(&[u16::from(b'A')]), None);

        let oversized = "é".repeat(STRING_LIMIT + 1) + "\0";
        let units: Vec<_> = oversized.encode_utf16().collect();
        assert_eq!(sanitize(&units).unwrap().chars().count(), STRING_LIMIT);
    }
}
