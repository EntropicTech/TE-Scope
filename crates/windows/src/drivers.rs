use optimizer_core::{DeviceStatus, DriverClass, DriverDevice, DriverInventory};
use std::{io, mem, ptr};
use time::OffsetDateTime;
use windows_sys::{
    Win32::{
        Devices::{DeviceAndDriverInstallation::*, Properties::*},
        Foundation::{ERROR_NO_MORE_ITEMS, INVALID_HANDLE_VALUE},
        Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
    },
    core::GUID,
};

const MAX_DEVICES: usize = 256;
const MAX_DEVICE_NODES: u32 = 4096;
const WINDOWS_EPOCH_SECONDS: i128 = 11_644_473_600;
const CLASSES: [(DriverClass, GUID); 5] = [
    (DriverClass::Display, GUID_DEVCLASS_DISPLAY),
    (DriverClass::StorageController, GUID_DEVCLASS_HDC),
    (DriverClass::StorageController, GUID_DEVCLASS_SCSIADAPTER),
    (DriverClass::Network, GUID_DEVCLASS_NET),
    (DriverClass::System, GUID_DEVCLASS_SYSTEM),
];

struct DeviceSet(HDEVINFO);

impl DeviceSet {
    fn present() -> io::Result<Self> {
        // Enumerate local present nodes of all classes, including nodes without a driver.
        let handle = unsafe {
            SetupDiGetClassDevsW(
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_ALLCLASSES,
            )
        };
        if handle == INVALID_HANDLE_VALUE as HDEVINFO {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn at(&self, index: u32) -> io::Result<SP_DEVINFO_DATA> {
        let mut device = SP_DEVINFO_DATA {
            cbSize: mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ClassGuid: GUID::from_u128(0),
            DevInst: 0,
            Reserved: 0,
        };
        // The API writes a native-sized device element into the initialized structure.
        if unsafe { SetupDiEnumDeviceInfo(self.0, index, &mut device) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(device)
    }
}

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // This wrapper owns the live device information set.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

pub fn collect() -> DriverInventory {
    let observed = OffsetDateTime::now_utc();
    let mut inventory = DriverInventory {
        collected_at: observed,
        partial: false,
        devices: Vec::new(),
    };
    inventory.partial |= collect_present(&mut inventory).is_err();
    inventory.devices.sort_by_key(|device| {
        (
            !matches!(device.status, DeviceStatus::Problem { .. }),
            device.class,
            std::cmp::Reverse(device.age_days),
        )
    });
    inventory
}

fn collect_present(inventory: &mut DriverInventory) -> io::Result<()> {
    let set = DeviceSet::present()?;
    for index in 0..MAX_DEVICE_NODES {
        let device = match set.at(index) {
            Ok(device) => device,
            Err(error) if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) => return Ok(()),
            Err(error) => return Err(error),
        };
        let status = device_status(&device);
        inventory.partial |= status == DeviceStatus::Unavailable;
        let class = class_of(device.ClassGuid);
        let problem = matches!(status, DeviceStatus::Problem { .. });
        if class == DriverClass::Other && !problem {
            continue;
        }
        let devices = &mut inventory.devices;
        if devices.len() == MAX_DEVICES {
            inventory.partial = true;
            if !problem {
                continue;
            }
            let Some(index) = devices
                .iter()
                .rposition(|device| !matches!(device.status, DeviceStatus::Problem { .. }))
            else {
                continue;
            };
            devices.swap_remove(index);
        }
        let mut summary = describe(&set, &device, class, status, inventory.collected_at);
        if problem {
            summary.problem_device_hash = problem_device_hash(&set, &device);
        }
        devices.push(summary);
    }
    Err(io::Error::other(
        "Priority device inventory reached its size limit",
    ))
}

fn describe(
    set: &DeviceSet,
    device: &SP_DEVINFO_DATA,
    class: DriverClass,
    status: DeviceStatus,
    observed: OffsetDateTime,
) -> DriverDevice {
    let date = package_date(set, device);
    DriverDevice {
        class,
        name: text_property(set, device, &DEVPKEY_Device_DeviceDesc),
        provider: text_property(set, device, &DEVPKEY_Device_DriverProvider),
        version: text_property(set, device, &DEVPKEY_Device_DriverVersion),
        package_date: date.map(|value| value.date().to_string()),
        age_days: date
            .and_then(|value| u32::try_from((observed.date() - value.date()).whole_days()).ok()),
        status,
        problem_device_hash: None,
    }
}

fn class_of(guid: GUID) -> DriverClass {
    CLASSES
        .iter()
        .find(|(_, class)| {
            class.data1 == guid.data1
                && class.data2 == guid.data2
                && class.data3 == guid.data3
                && class.data4 == guid.data4
        })
        .map_or(DriverClass::Other, |(class, _)| *class)
}

fn device_status(device: &SP_DEVINFO_DATA) -> DeviceStatus {
    let mut flags = 0;
    let mut code = 0;
    // Both output pointers reference live u32s. DevInst was returned by SetupAPI.
    let result = unsafe { CM_Get_DevNode_Status(&mut flags, &mut code, device.DevInst, 0) };
    if result != CR_SUCCESS {
        DeviceStatus::Unavailable
    } else if flags & DN_HAS_PROBLEM != 0 {
        DeviceStatus::Problem { code }
    } else {
        DeviceStatus::NoProblemReported
    }
}

fn problem_device_hash(set: &DeviceSet, device: &SP_DEVINFO_DATA) -> Option<[u8; 32]> {
    let mut instance_id = [0_u16; MAX_DEVICE_ID_LEN as usize];
    let mut length = 0;
    // The element belongs to the live set. Windows writes at most the given
    // count of UTF-16 units and returns the required count including the terminator.
    let ok = unsafe {
        SetupDiGetDeviceInstanceIdW(
            set.0,
            device,
            instance_id.as_mut_ptr(),
            instance_id.len() as u32,
            &mut length,
        )
    };
    if ok == 0 || length <= 1 || length as usize > instance_id.len() {
        return None;
    }
    let id = &instance_id[..length as usize - 1];
    let mut hash = [0_u8; 32];
    // The Windows x64 UTF-16 slice provides initialized little-endian bytes.
    // BCrypt reads those bytes synchronously and writes the 32-byte SHA-256
    // digest. The algorithm pseudo-handle requires no close.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            ptr::null(),
            0,
            id.as_ptr().cast(),
            mem::size_of_val(id) as u32,
            hash.as_mut_ptr(),
            hash.len() as u32,
        )
    };
    (status == 0).then_some(hash)
}

fn package_date(set: &DeviceSet, device: &SP_DEVINFO_DATA) -> Option<OffsetDateTime> {
    let mut bytes = [0; 8];
    let (kind, length) = property(set, device, &DEVPKEY_Device_DriverDate, &mut bytes)?;
    if kind != DEVPROP_TYPE_FILETIME || length != bytes.len() {
        return None;
    }
    let ticks = u64::from_le_bytes(bytes);
    if ticks == 0 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp_nanos(
        i128::from(ticks) * 100 - WINDOWS_EPOCH_SECONDS * 1_000_000_000,
    )
    .ok()
}

fn text_property(set: &DeviceSet, device: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<String> {
    let mut bytes = [0; 1024];
    let (kind, length) = property(set, device, key, &mut bytes)?;
    let (pairs, remainder) = bytes[..length].as_chunks::<2>();
    if kind != DEVPROP_TYPE_STRING || !remainder.is_empty() {
        return None;
    }
    let units = pairs
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .take_while(|&unit| unit != 0);
    let clean: String = char::decode_utf16(units)
        .map(|character| character.unwrap_or(char::REPLACEMENT_CHARACTER))
        .filter(|character| !character.is_control() && !matches!(*character,
            '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        ))
        .take(128)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

fn property(
    set: &DeviceSet,
    device: &SP_DEVINFO_DATA,
    key: &DEVPROPKEY,
    buffer: &mut [u8],
) -> Option<(DEVPROPTYPE, usize)> {
    read_property(set, device, key, buffer).ok()
}

fn read_property(
    set: &DeviceSet,
    device: &SP_DEVINFO_DATA,
    key: &DEVPROPKEY,
    buffer: &mut [u8],
) -> io::Result<(DEVPROPTYPE, usize)> {
    let mut kind = 0;
    let mut length = 0;
    // This live buffer is writable for the supplied byte count. The device belongs to this set.
    let ok = unsafe {
        SetupDiGetDevicePropertyW(
            set.0,
            device,
            key,
            &mut kind,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut length,
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize > buffer.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((kind, length as usize))
}

#[cfg(feature = "driver-update-check")]
pub(super) mod update_matches {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;

    #[derive(Default)]
    pub struct Matches {
        by_id: HashMap<String, Option<u32>>,
        devices: HashMap<u32, DriverDevice>,
        pub partial: bool,
    }

    impl Matches {
        pub fn collect(ids: &HashSet<String>, observed: OffsetDateTime) -> Self {
            let mut output = Self::default();
            if !ids.is_empty() {
                output.partial |= output.enumerate(ids, observed).is_err();
            }
            output
        }

        fn enumerate(&mut self, ids: &HashSet<String>, observed: OffsetDateTime) -> io::Result<()> {
            let set = DeviceSet::present()?;
            let mut buffer = [0u8; 16 * 1024];
            for index in 0..MAX_DEVICE_NODES {
                let device = match set.at(index) {
                    Ok(device) => device,
                    Err(error) if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) => {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let mut matched = false;
                for key in [&DEVPKEY_Device_HardwareIds, &DEVPKEY_Device_CompatibleIds] {
                    let result = read_property(&set, &device, key, &mut buffer);
                    let (kind, length) = match result {
                        Ok(property) => property,
                        Err(error) if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) => {
                            continue;
                        }
                        Err(_) => {
                            self.partial = true;
                            continue;
                        }
                    };
                    if kind != DEVPROP_TYPE_STRING_LIST
                        || visit_ids(&buffer[..length], |id| {
                            if ids.contains(&id) {
                                matched = true;
                                self.observe_id(id, index);
                            }
                        })
                        .is_none()
                    {
                        self.partial = true;
                    }
                }
                if matched {
                    self.devices.insert(
                        index,
                        describe(
                            &set,
                            &device,
                            class_of(device.ClassGuid),
                            device_status(&device),
                            observed,
                        ),
                    );
                }
            }
            Err(io::Error::other(
                "Present device enumeration reached its size limit",
            ))
        }

        fn observe_id(&mut self, id: String, index: u32) {
            self.by_id
                .entry(id)
                .and_modify(|identity| {
                    if *identity != Some(index) {
                        *identity = None;
                    }
                })
                .or_insert(Some(index));
        }

        pub fn association(&self, id: &str) -> (Option<&DriverDevice>, bool) {
            match self.by_id.get(id) {
                Some(Some(index)) if !self.partial => (self.devices.get(index), false),
                Some(None) => (None, true),
                _ => (None, false),
            }
        }
    }

    fn visit_ids(bytes: &[u8], mut visit: impl FnMut(String)) -> Option<()> {
        // SetupAPI represents an empty ID list with a single UTF-16 terminator.
        if bytes == [0, 0] {
            return Some(());
        }
        let (pairs, remainder) = bytes.as_chunks::<2>();
        if !remainder.is_empty() || !pairs.ends_with(&[[0, 0], [0, 0]]) {
            return None;
        }
        let entries = &pairs[..pairs.len() - 2];
        if entries.is_empty() {
            return Some(());
        }
        for entry in entries.split(|pair| *pair == [0, 0]) {
            if entry.is_empty() {
                return None;
            }
            let units: Vec<_> = entry.iter().copied().map(u16::from_le_bytes).collect();
            visit(String::from_utf16(&units).ok()?.to_ascii_uppercase());
        }
        Some(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn hardware_ids_require_utf16_lists_and_exact_case_insensitive_identity() {
            let bytes: Vec<_> = "pci\\ven_1002\0abc\0\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let mut found = Vec::new();
            assert_eq!(visit_ids(&bytes, |id| found.push(id)), Some(()));
            assert_eq!(found, [r"PCI\VEN_1002", "ABC"]);
            assert!(visit_ids(&bytes[..bytes.len() - 1], |_| {}).is_none());
            assert_eq!(
                visit_ids(&[0, 0], |_| panic!("empty list has no IDs")),
                Some(())
            );

            let mut matches = Matches::default();
            matches.observe_id(found[0].clone(), 1);
            matches.observe_id(found[0].clone(), 1);
            assert!(!matches.association(&found[0]).1);
            matches.observe_id(found[0].clone(), 2);
            assert!(matches.association(&found[0]).1);
            assert!(!matches.association("PCI").1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_present_devices_have_distinct_repeatable_hashes() {
        let set = DeviceSet::present().unwrap();
        let first = set.at(0).unwrap();
        let second = set.at(1).unwrap();
        let hash = problem_device_hash(&set, &first).unwrap();
        assert!(problem_device_hash(&set, &first).is_some_and(|repeated| repeated == hash));
        assert!(problem_device_hash(&set, &second).is_some_and(|other| other != hash));
    }
}
