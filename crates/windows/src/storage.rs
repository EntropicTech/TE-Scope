use optimizer_core::{DriveHealth, NvmeHealth, SmartHealth, StorageInventory};
use std::{
    io,
    mem::{offset_of, size_of},
    ptr,
};
use time::OffsetDateTime;
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::*,
    Foundation::{CloseHandle, ERROR_NO_MORE_ITEMS, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BusTypeAta, BusTypeNvme, BusTypeRAID, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeUsb,
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{IO::DeviceIoControl, Ioctl::*},
};

const MAX_DISKS: u32 = 64;
const NVME_LOG_SIZE: usize = 512;
const NVME_HEALTH_PAGE: u32 = 2;
const QUERY_PARAMETERS: usize = offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
const RESPONSE_PROTOCOL: usize = offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
const PROTOCOL_SIZE: usize = size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();

pub mod self_test;

#[repr(align(8))]
struct Aligned<const N: usize>([u8; N]);

struct DeviceSet(HDEVINFO);

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // This wrapper owns the local SetupAPI set.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

struct Disk(HANDLE);

impl Drop for Disk {
    fn drop(&mut self) {
        // CreateFileW returned a valid, uniquely owned handle.
        unsafe { CloseHandle(self.0) };
    }
}

pub fn collect() -> StorageInventory {
    let mut result = StorageInventory {
        collected_at: OffsetDateTime::now_utc(),
        partial: false,
        drives: Vec::new(),
        recent_events: None,
    };
    result.partial = collect_drives(&mut result.drives).is_err();
    result
        .drives
        .sort_by_key(|drive| (drive.disk_number.is_none(), drive.disk_number));
    result.recent_events = crate::storage_events::collect().ok();
    result
}

fn collect_drives(drives: &mut Vec<DriveHealth>) -> io::Result<()> {
    // These flags request present disk interfaces in the local machine's device tree.
    let handle = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            ptr::null(),
            ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if handle == INVALID_HANDLE_VALUE as HDEVINFO {
        return Err(io::Error::last_os_error());
    }
    let set = DeviceSet(handle);
    for index in 0..=MAX_DISKS {
        let mut interface = SP_DEVICE_INTERFACE_DATA {
            cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            InterfaceClassGuid: GUID_DEVINTERFACE_DISK,
            Flags: 0,
            Reserved: 0,
        };
        // Windows receives a live, native-sized interface structure.
        if unsafe {
            SetupDiEnumDeviceInterfaces(
                set.0,
                ptr::null(),
                &GUID_DEVINTERFACE_DISK,
                index,
                &mut interface,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                Ok(())
            } else {
                Err(error)
            };
        }
        if index == MAX_DISKS {
            break;
        }
        drives.push(match open_disk(&set, &interface) {
            Some(disk) => inspect(&disk),
            None => DriveHealth {
                disk_number: None,
                model: None,
                bus: None,
                smart: SmartHealth::Unavailable,
            },
        });
    }
    Err(io::Error::other("Disk inventory reached its size limit"))
}

fn open_disk(set: &DeviceSet, interface: &SP_DEVICE_INTERFACE_DATA) -> Option<Disk> {
    let mut detail = Aligned([0_u8; 2048]);
    let header = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
    detail.0[..4].copy_from_slice(&header.to_le_bytes());
    // The detail buffer is aligned and receives the native header plus a NUL-terminated UTF-16 path.
    if unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            set.0,
            interface,
            detail.0.as_mut_ptr().cast(),
            detail.0.len() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        return None;
    }
    let path = &detail.0[offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath)..];
    let (units, _) = path.as_chunks::<2>();
    let end = units.iter().position(|unit| *unit == [0, 0])?;
    if end == 0 {
        return None;
    }
    // The path comes from SetupAPI and has a terminator in the aligned buffer.
    // Open with zero desired access and request only read-only metadata controls.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr().cast(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    (handle != INVALID_HANDLE_VALUE).then(|| Disk(handle))
}

fn inspect(disk: &Disk) -> DriveHealth {
    let (disk_number, model, bus) = disk_identity(disk);
    let nvme = (bus == Some(BusTypeNvme as u32))
        .then(|| read_nvme(disk))
        .flatten();
    let smart = nvme.map_or_else(|| predict_failure(disk), |log| SmartHealth::Nvme { log });
    DriveHealth {
        disk_number,
        model,
        bus: bus.map(bus_name),
        smart,
    }
}

fn disk_identity(disk: &Disk) -> (Option<u32>, Option<String>, Option<u32>) {
    let mut number = Aligned([0_u8; size_of::<STORAGE_DEVICE_NUMBER>()]);
    let disk_number = ioctl(disk, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut number.0)
        .and_then(|returned| read_u32(returned, offset_of!(STORAGE_DEVICE_NUMBER, DeviceNumber)));
    let mut descriptor = Aligned([0_u8; 4096]);
    let query = property_request(StorageDeviceProperty);
    let descriptor = ioctl(
        disk,
        IOCTL_STORAGE_QUERY_PROPERTY,
        &query.0,
        &mut descriptor.0,
    );
    let model = descriptor.and_then(|bytes| {
        let offset = read_u32(
            bytes,
            offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset),
        )? as usize;
        let header = offset_of!(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties);
        let text = bytes.get(offset..).filter(|_| offset >= header)?;
        let end = text.iter().position(|&byte| byte == 0)?;
        let model: String = text[..end]
            .iter()
            .copied()
            .filter(|byte| byte.is_ascii_graphic() || *byte == b' ')
            .take(128)
            .map(char::from)
            .collect();
        let model = model.trim();
        (!model.is_empty()).then(|| model.to_owned())
    });
    let bus = descriptor
        .and_then(|bytes| read_u32(bytes, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType)));
    (disk_number, model, bus)
}

fn property_request(
    property: STORAGE_PROPERTY_ID,
) -> Aligned<{ size_of::<STORAGE_PROPERTY_QUERY>() }> {
    let mut bytes = Aligned([0; size_of::<STORAGE_PROPERTY_QUERY>()]);
    bytes.0[..4].copy_from_slice(&property.to_le_bytes());
    bytes.0[4..8].copy_from_slice(&PropertyStandardQuery.to_le_bytes());
    bytes
}

fn read_nvme(disk: &Disk) -> Option<NvmeHealth> {
    let page = query_nvme::<NVME_LOG_SIZE>(
        disk,
        StorageDeviceProtocolSpecificProperty,
        NVMeDataTypeLogPage,
        NVME_HEALTH_PAGE,
    )?;
    NvmeHealth::from_log_page(&page)
}

fn query_nvme<const SIZE: usize>(
    disk: &Disk,
    property: STORAGE_PROPERTY_ID,
    data_type: STORAGE_PROTOCOL_NVME_DATA_TYPE,
    request_value: u32,
) -> Option<[u8; SIZE]> {
    let mut request = Aligned([0_u8; QUERY_PARAMETERS + PROTOCOL_SIZE + 4096]);
    let request = request
        .0
        .get_mut(..QUERY_PARAMETERS + PROTOCOL_SIZE + SIZE)?;
    let header = property_request(property);
    request[..QUERY_PARAMETERS].copy_from_slice(&header.0[..QUERY_PARAMETERS]);
    let protocol = &mut request[QUERY_PARAMETERS..];
    for (offset, value) in [
        (
            offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolType),
            ProtocolTypeNvme as u32,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, DataType),
            data_type as u32,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataRequestValue),
            request_value,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataOffset),
            PROTOCOL_SIZE as u32,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataLength),
            SIZE as u32,
        ),
    ] {
        protocol[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    let mut response = Aligned([0_u8; RESPONSE_PROTOCOL + PROTOCOL_SIZE + 4096]);
    let output = response
        .0
        .get_mut(..RESPONSE_PROTOCOL + PROTOCOL_SIZE + SIZE)?;
    let response = ioctl(disk, IOCTL_STORAGE_QUERY_PROPERTY, request, output)?;
    let expected = size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() as u32;
    if read_u32(response, 0)? != expected || read_u32(response, 4)? != expected {
        return None;
    }
    let protocol = response.get(RESPONSE_PROTOCOL..)?;
    if read_u32(
        protocol,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolType),
    )? != ProtocolTypeNvme as u32
        || read_u32(
            protocol,
            offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, DataType),
        )? != data_type as u32
    {
        return None;
    }
    let offset = read_u32(
        protocol,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataOffset),
    )? as usize;
    let length = read_u32(
        protocol,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataLength),
    )? as usize;
    if offset < PROTOCOL_SIZE || length < SIZE {
        return None;
    }
    let data = protocol.get(offset..offset.checked_add(length)?)?;
    data[..SIZE].try_into().ok()
}

fn predict_failure(disk: &Disk) -> SmartHealth {
    let mut buffer = Aligned([0_u8; size_of::<STORAGE_PREDICT_FAILURE>()]);
    match ioctl(disk, IOCTL_STORAGE_PREDICT_FAILURE, &[], &mut buffer.0)
        .filter(|bytes| bytes.len() == size_of::<STORAGE_PREDICT_FAILURE>())
        .and_then(|bytes| read_u32(bytes, 0))
    {
        Some(flag) => SmartHealth::WindowsPrediction {
            failure_predicted: flag != 0,
        },
        None => SmartHealth::Unavailable,
    }
}

fn ioctl<'a>(disk: &Disk, code: u32, input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut length = 0;
    // The synchronous call receives live buffers whose sizes fit u32.
    let ok = unsafe {
        DeviceIoControl(
            disk.0,
            code,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut length,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    output.get(..length as usize)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn bus_name(bus: u32) -> String {
    if bus == BusTypeNvme as u32 {
        "NVMe".into()
    } else if bus == BusTypeSata as u32 {
        "SATA".into()
    } else if bus == BusTypeAta as u32 {
        "ATA".into()
    } else if bus == BusTypeUsb as u32 {
        "USB".into()
    } else if bus == BusTypeScsi as u32 {
        "SCSI".into()
    } else if bus == BusTypeRAID as u32 {
        "RAID".into()
    } else if bus == BusTypeSas as u32 {
        "SAS".into()
    } else {
        format!("Windows bus type {bus}")
    }
}
