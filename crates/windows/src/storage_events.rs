//! Selected storage events from the local System log, read without message rendering.

use std::{io, mem, ptr, slice};

use optimizer_core::{STORAGE_EVENT_DAYS, STORAGE_EVENT_LIMIT, StorageEvent, StorageEvents};
use time::OffsetDateTime;
use windows_sys::Win32::{
    Foundation::ERROR_NO_MORE_ITEMS,
    System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateRenderContext, EvtNext, EvtQuery,
        EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem,
        EvtRenderEventValues, EvtSystemEventID, EvtSystemEventRecordId, EvtSystemLevel,
        EvtSystemPropertyIdEND, EvtSystemProviderName, EvtSystemTimeCreated, EvtVarTypeByte,
        EvtVarTypeFileTime, EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt64,
    },
};

const NEXT_TIMEOUT_MS: u32 = 100;
const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;

// Disk device/controller errors, I/O failures and retries, and surprise removal.
// Storage miniport resets and NTFS consistency or flush errors are separate groups.
// https://learn.microsoft.com/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors
const SOURCES: &[(&[&str], &[u16])] = &[
    (&["disk", "Disk"], &[7, 11, 15, 51, 153, 157]),
    (
        &[
            "storahci",
            "stornvme",
            "storport",
            "Microsoft-Windows-StorPort",
        ],
        &[129],
    ),
    (&["Ntfs", "Microsoft-Windows-Ntfs"], &[50, 55, 98, 140]),
];

pub fn collect() -> io::Result<StorageEvents> {
    collect_for_days(STORAGE_EVENT_DAYS)
}

pub(crate) fn collect_for_days(days: u32) -> io::Result<StorageEvents> {
    let lookback_ms = u64::from(days) * 24 * 60 * 60 * 1_000;
    collect_matching(&format!(
        "TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= {lookback_ms}]"
    ))
}

pub(crate) fn collect_matching(time: &str) -> io::Result<StorageEvents> {
    let filter = wide(&query_filter(time));
    // The NUL-terminated XML specifies the fixed channel and lives through the
    // call. A zero session selects the local machine. The query stays on this thread.
    let query = EventHandle::new(unsafe {
        EvtQuery(
            0,
            ptr::null(),
            filter.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    })?;
    // System context takes zero paths and a null path array. It stays on this thread.
    let context = EventHandle::new(unsafe {
        EvtCreateRenderContext(0, ptr::null(), EvtRenderContextSystem)
    })?;

    let mut result = StorageEvents {
        partial: false,
        events: Vec::new(),
    };
    for index in 0..STORAGE_EVENT_LIMIT {
        let mut raw = 0;
        let mut returned = 0;
        // The same-thread query is live. The output array has one writable slot
        // and returned points to a writable count for the duration of the call.
        let ok = unsafe { EvtNext(query.0, 1, &mut raw, NEXT_TIMEOUT_MS, 0, &mut returned) };
        if ok == 0 {
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_NO_MORE_ITEMS as i32) {
                result.partial = true;
            }
            break;
        }
        let event = EventHandle::new(raw).ok();
        result.partial |= index + 1 == STORAGE_EVENT_LIMIT;
        match event
            .filter(|_| returned == 1)
            .and_then(|event| render(&context, &event))
        {
            Some(record) => result.events.push(record),
            None => result.partial = true,
        }
    }
    Ok(result)
}

pub(crate) struct EventHandle(pub(crate) EVT_HANDLE);

impl EventHandle {
    pub(crate) fn new(raw: EVT_HANDLE) -> io::Result<Self> {
        if raw == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(raw))
    }
}

impl Drop for EventHandle {
    fn drop(&mut self) {
        // The handle is owned exactly once, and closed on its creating thread.
        unsafe { EvtClose(self.0) };
    }
}

fn render(context: &EventHandle, event: &EventHandle) -> Option<StorageEvent> {
    // A bounded, initialized, 8-byte-aligned buffer for x64 EVT_VARIANTs
    // and their trailing string storage. Its address stays stable through decoding.
    let mut buffer = [0_u64; 512];
    let capacity = mem::size_of_val(&buffer);
    let base = buffer.as_mut_ptr().cast::<u8>();
    let mut used = 0;
    let mut count = 0;
    // Both handles are live on this thread. The buffer is writable for capacity
    // bytes and both counters remain writable for the duration of the call.
    let ok = unsafe {
        EvtRender(
            context.0,
            event.0,
            EvtRenderEventValues,
            capacity as u32,
            base.cast(),
            &mut used,
            &mut count,
        )
    };
    let count = count as usize;
    let used = used as usize;
    let headers_size = (EvtSystemPropertyIdEND as usize) * mem::size_of::<EVT_VARIANT>();
    if ok == 0
        || count != EvtSystemPropertyIdEND as usize
        || !(headers_size..=capacity).contains(&used)
    {
        return None;
    }

    // Successful EvtRender initializes count consecutive variants. The checks
    // above put the array inside the live buffer, which provides x64 alignment.
    let values = unsafe { slice::from_raw_parts(base.cast::<EVT_VARIANT>(), count) };
    let provider = &values[EvtSystemProviderName as usize];
    let event_id = &values[EvtSystemEventID as usize];
    let record_id = &values[EvtSystemEventRecordId as usize];
    let timestamp = &values[EvtSystemTimeCreated as usize];
    let level = &values[EvtSystemLevel as usize];
    if provider.Type != EvtVarTypeString as u32
        || event_id.Type != EvtVarTypeUInt16 as u32
        || record_id.Type != EvtVarTypeUInt64 as u32
        || timestamp.Type != EvtVarTypeFileTime as u32
        || level.Type != EvtVarTypeByte as u32
    {
        return None;
    }

    // Exact scalar tags above establish the active union fields. String storage
    // is handled separately after checking its location in the render buffer.
    let (name, event_id, record_id, ticks, level) = unsafe {
        (
            provider.Anonymous.StringVal,
            event_id.Anonymous.UInt16Val,
            record_id.Anonymous.UInt64Val,
            timestamp.Anonymous.FileTimeVal,
            level.Anonymous.ByteVal,
        )
    };
    let offset = name.addr().checked_sub(base.addr())?;
    if offset < headers_size || !offset.is_multiple_of(mem::align_of::<u16>()) || offset >= used {
        return None;
    }
    // This pointer derives from the live buffer. The checked, aligned offset and
    // rounded-down length bound all reads to bytes supplied by EvtRender.
    let name =
        unsafe { slice::from_raw_parts(base.add(offset).cast::<u16>(), (used - offset) / 2) };
    let terminator = name.iter().position(|&unit| unit == 0)?;
    let provider = SOURCES
        .iter()
        .filter(|(_, ids)| ids.contains(&event_id))
        .flat_map(|(providers, _)| providers.iter().copied())
        .find(|candidate| {
            candidate
                .encode_utf16()
                .eq(name[..terminator].iter().copied())
        })?;
    if record_id == 0 || ticks == 0 || !(1..=3).contains(&level) {
        return None;
    }
    let occurred_at =
        OffsetDateTime::from_unix_timestamp_nanos((i128::from(ticks) - FILETIME_UNIX_EPOCH) * 100)
            .ok()?;
    Some(StorageEvent {
        provider: provider.to_owned(),
        event_id,
        record_id,
        level: Some(level),
        occurred_at,
    })
}

fn query_filter(time: &str) -> String {
    let time = time
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    // Keep each selector below Event Log's XPath expression limit.
    let selectors = SOURCES
        .iter()
        .map(|(providers, ids)| {
            let providers = providers
                .iter()
                .map(|name| format!("Provider[@Name='{name}']"))
                .collect::<Vec<_>>()
                .join(" or ");
            let ids = ids
                .iter()
                .map(|id| format!("EventID={id}"))
                .collect::<Vec<_>>()
                .join(" or ");
            format!(
                "<Select Path=\"System\">*[System[{time} and (Level=1 or Level=2 or Level=3) and ({providers}) and ({ids})]]</Select>"
            )
        })
        .collect::<String>();
    format!("<QueryList><Query Id=\"0\" Path=\"System\">{selectors}</Query></QueryList>")
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

pub(crate) fn canonical_provider(name: &str, id: u16) -> Option<&'static str> {
    SOURCES
        .iter()
        .filter(|(_, ids)| ids.contains(&id))
        .flat_map(|(providers, _)| providers.iter().copied())
        .find(|&provider| provider == name)
}
