use std::{collections::BTreeMap, mem::size_of, ptr};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    System::SystemInformation::{
        CpuSetInformation, GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION,
    },
};

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct LogicalProcessor {
    pub core: u8,
    pub scheduling_class: u8,
}

pub fn logical_processors() -> BTreeMap<(u32, u32), LogicalProcessor> {
    let mut needed = 0;
    // A null zero-length buffer asks Windows for the required size. A null process uses all sets.
    let ok =
        unsafe { GetSystemCpuSetInformation(ptr::null_mut(), 0, &mut needed, ptr::null_mut(), 0) };
    if (ok == 0
        && std::io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32))
        || !(8..=256 * 1024).contains(&needed)
    {
        return BTreeMap::new();
    }
    let mut words = vec![0_u64; (needed as usize).div_ceil(size_of::<u64>())];
    let capacity = size_of_val(words.as_slice());
    // Live storage is aligned and writable for capacity bytes. The returned length is validated below.
    let ok = unsafe {
        GetSystemCpuSetInformation(
            words.as_mut_ptr().cast(),
            capacity as u32,
            &mut needed,
            ptr::null_mut(),
            0,
        )
    };
    if ok == 0 || needed as usize > capacity {
        return BTreeMap::new();
    }
    // The buffer is initialized and contains at least the returned length.
    let bytes = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), needed as usize) };
    parse_sets(bytes)
}

fn parse_sets(mut bytes: &[u8]) -> BTreeMap<(u32, u32), LogicalProcessor> {
    let mut processors = BTreeMap::new();
    while let Some(header) = bytes.get(..8) {
        let length = u32::from_le_bytes(header[..4].try_into().expect("4 bytes")) as usize;
        let record_type = i32::from_le_bytes(header[4..].try_into().expect("4 bytes"));
        if !(8..=bytes.len()).contains(&length) {
            break;
        }
        if record_type == CpuSetInformation && length >= size_of::<SYSTEM_CPU_SET_INFORMATION>() {
            // The checked record contains a complete CPU-set structure. The type selects this
            // integer-only union variant, and an unaligned read handles variable-sized records.
            let set = unsafe {
                bytes
                    .as_ptr()
                    .cast::<SYSTEM_CPU_SET_INFORMATION>()
                    .read_unaligned()
                    .Anonymous
                    .CpuSet
            };
            // This byte contains the Windows scheduling class for this logical processor.
            let scheduling_class = unsafe { set.Anonymous2.SchedulingClass };
            processors.insert(
                (u32::from(set.Group), u32::from(set.LogicalProcessorIndex)),
                LogicalProcessor {
                    core: set.CoreIndex,
                    scheduling_class,
                },
            );
        }
        bytes = &bytes[length..];
    }
    processors
}
