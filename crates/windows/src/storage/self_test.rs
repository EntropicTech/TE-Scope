//! The fixed, owner-initiated NVMe short device self-test.

use super::{Aligned, Disk, disk_identity, query_nvme, read_u32};
use optimizer_core::{NvmeSelfTestLog, SmartTestState};
use std::{
    io,
    mem::{offset_of, size_of},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BusTypeNvme, CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{IO::DeviceIoControl, Ioctl::*},
};

const IDENTIFY_CONTROLLER: u32 = 1;
const IDENTIFY_SIZE: usize = 4096;
const SELF_TEST_PAGE: u32 = 6;
const ADMIN_COMMAND_SIZE: usize = 64;
const COMMAND_OFFSET: usize = offset_of!(STORAGE_PROTOCOL_COMMAND, Command);

pub struct NvmeTestDrive {
    disk: Disk,
    pub model: Option<String>,
}

impl NvmeTestDrive {
    pub fn open_for_test(disk_number: u32) -> Result<Self, SmartTestState> {
        Self::open(disk_number, GENERIC_READ | GENERIC_WRITE)
    }

    fn open(disk_number: u32, access: u32) -> Result<Self, SmartTestState> {
        let path: Vec<u16> = format!(r"\\.\PhysicalDrive{disk_number}")
            .encode_utf16()
            .chain([0])
            .collect();
        // NUL-terminated path is constructed solely from the validated numeric selector.
        // The caller owns the returned handle and closes it when the workflow ends.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(SmartTestState::Unavailable);
        }
        let disk = Disk(handle);
        let (number, model, bus) = disk_identity(&disk);
        if number != Some(disk_number) || bus.is_none() {
            return Err(SmartTestState::Unavailable);
        }
        if bus != Some(BusTypeNvme as u32) {
            return Err(SmartTestState::Unsupported);
        }
        Ok(Self { disk, model })
    }

    pub fn supports_self_test(&self) -> Option<bool> {
        let page = query_nvme::<IDENTIFY_SIZE>(
            &self.disk,
            StorageAdapterProtocolSpecificProperty,
            NVMeDataTypeIdentify,
            IDENTIFY_CONTROLLER,
        )?;
        let oacs = u16::from_le_bytes(page.get(256..258)?.try_into().ok()?);
        Some(oacs & (1 << 4) != 0)
    }

    pub fn log(&self) -> Option<NvmeSelfTestLog> {
        let page = query_nvme::<{ NvmeSelfTestLog::SIZE }>(
            &self.disk,
            StorageAdapterProtocolSpecificProperty,
            NVMeDataTypeLogPage,
            SELF_TEST_PAGE,
        )?;
        NvmeSelfTestLog::parse(&page)
    }

    /// Call only after preflight on this handle and explicit owner confirmation.
    pub fn start_short(&self) -> Result<(), SmartTestState> {
        let mut request = short_request();
        let length = request.0.len() as u32;
        let buffer = request.0.as_mut_ptr().cast();
        let mut returned = 0;
        // METHOD_BUFFERED accepts the same live, aligned input and output buffer.
        // The fixed command has no transfer payload, DMA pointers, or error buffer.
        let ok = unsafe {
            DeviceIoControl(
                self.disk.0,
                IOCTL_STORAGE_PROTOCOL_COMMAND,
                buffer,
                length,
                buffer,
                length,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(SmartTestState::StartNotConfirmed {
                windows_error: io::Error::last_os_error().raw_os_error(),
                protocol_status: None,
                protocol_error: None,
            });
        }
        let header = request.0.get(..returned as usize).unwrap_or_default();
        let protocol_status = read_u32(header, offset_of!(STORAGE_PROTOCOL_COMMAND, ReturnStatus));
        if protocol_status == Some(STORAGE_PROTOCOL_STATUS_SUCCESS) {
            return Ok(());
        }
        Err(SmartTestState::StartNotConfirmed {
            windows_error: None,
            protocol_status,
            protocol_error: read_u32(header, offset_of!(STORAGE_PROTOCOL_COMMAND, ErrorCode)),
        })
    }
}

fn short_request() -> Aligned<{ COMMAND_OFFSET + ADMIN_COMMAND_SIZE }> {
    let mut buffer = Aligned([0; COMMAND_OFFSET + ADMIN_COMMAND_SIZE]);
    for (offset, value) in [
        (
            offset_of!(STORAGE_PROTOCOL_COMMAND, Version),
            STORAGE_PROTOCOL_STRUCTURE_VERSION,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_COMMAND, Length),
            size_of::<STORAGE_PROTOCOL_COMMAND>() as u32,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_COMMAND, ProtocolType),
            ProtocolTypeNvme as u32,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_COMMAND, Flags),
            STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST,
        ),
        (
            offset_of!(STORAGE_PROTOCOL_COMMAND, CommandLength),
            ADMIN_COMMAND_SIZE as u32,
        ),
        (offset_of!(STORAGE_PROTOCOL_COMMAND, TimeOutValue), 10),
        (
            offset_of!(STORAGE_PROTOCOL_COMMAND, CommandSpecific),
            STORAGE_PROTOCOL_SPECIFIC_NVME_ADMIN_COMMAND,
        ),
        // NVMe opcode 14h, all active namespaces, short test (CDW10 value 1).
        (COMMAND_OFFSET, 0x14),
        (COMMAND_OFFSET + 4, u32::MAX),
        (COMMAND_OFFSET + 40, 1),
    ] {
        buffer.0[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    buffer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passthrough_has_only_the_fixed_short_self_test_command() {
        let packet = short_request();
        let command = &packet.0[COMMAND_OFFSET..];
        assert_eq!(read_u32(command, 0), Some(0x14));
        assert_eq!(read_u32(command, 4), Some(u32::MAX));
        assert_eq!(read_u32(command, 40), Some(1));
        assert!(
            command[8..40]
                .iter()
                .chain(&command[44..])
                .all(|&byte| byte == 0)
        );
        assert_eq!(
            read_u32(
                &packet.0,
                offset_of!(STORAGE_PROTOCOL_COMMAND, DataToDeviceTransferLength)
            ),
            Some(0)
        );
    }

    #[test]
    #[ignore = "Queries real NVMe hardware without starting a self-test"]
    fn windows_self_test_capability_and_log_probe() {
        let inventory = super::super::collect();
        let mut readable = 0;
        for drive in inventory.drives {
            let Some(number) = drive.disk_number else {
                continue;
            };
            if drive.bus.as_deref() != Some("NVMe") {
                continue;
            }
            let Ok(drive) = NvmeTestDrive::open(number, 0) else {
                println!("Disk {number}: metadata unavailable");
                continue;
            };
            let support = drive.supports_self_test();
            let log = if support == Some(true) {
                drive.log()
            } else {
                None
            };
            println!(
                "Disk {number}: support {support:?}, log readable {}, idle {:?}",
                log.is_some(),
                log.as_ref().map(NvmeSelfTestLog::idle)
            );
            readable += usize::from(log.is_some());
        }
        assert!(
            readable > 0,
            "no NVMe self-test log was readable on this host"
        );
    }
}
