//! Shared synchronous event-log reader. All handles stay on their query thread.

use crate::storage_events::EventHandle;
use optimizer_core::{
    bugchecks::EventKey,
    timeline::{Availability, Window},
};
use std::{io, mem, slice};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use windows_sys::Win32::{Foundation::ERROR_NO_MORE_ITEMS, System::EventLog::*};

const HEADER: [&str; 5] = [
    "Event/System/Provider/@Name",
    "Event/System/EventID",
    "Event/System/EventRecordID",
    "Event/System/TimeCreated/@SystemTime",
    "Event/System/Level",
];

pub(crate) struct Event {
    pub provider: String,
    pub id: u16,
    pub key: EventKey,
    pub level: Option<u8>,
    fields: Vec<Option<Field>>,
}

enum Field {
    Text(String),
    Number(u32),
    Boolean(bool),
}

impl Event {
    pub fn text(&self, index: usize) -> Option<&str> {
        match self.fields.get(index)?.as_ref()? {
            Field::Text(value) => Some(value),
            _ => None,
        }
    }

    pub fn number(&self, index: usize, radix: u32) -> Option<u32> {
        match self.fields.get(index)?.as_ref()? {
            Field::Text(value) => {
                let value = value.trim();
                let hex = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"));
                u32::from_str_radix(hex.unwrap_or(value), if hex.is_some() { 16 } else { radix })
                    .ok()
            }
            Field::Number(value) => Some(*value),
            Field::Boolean(_) => None,
        }
    }

    pub fn flag(&self, index: usize) -> Option<bool> {
        match self.fields.get(index)?.as_ref()? {
            Field::Boolean(value) => Some(*value),
            Field::Text(value) => value.parse().ok(),
            Field::Number(_) => None,
        }
    }
}

pub(crate) fn window_predicate(window: Window) -> io::Result<String> {
    let timestamp = |time: OffsetDateTime| time.format(&Rfc3339).map_err(io::Error::other);
    Ok(format!(
        "TimeCreated[@SystemTime >= '{}' and @SystemTime <= '{}']",
        timestamp(window.start())?,
        timestamp(window.end())?
    ))
}

pub(crate) fn visit(
    channel: &'static str,
    selector: &str,
    fields: &[&str],
    limit: usize,
    mut read: impl FnMut(Event) -> bool,
) -> io::Result<Availability> {
    let selector = wide(selector);
    let channel = wide(channel);
    let paths: Vec<_> = HEADER
        .into_iter()
        .chain(fields.iter().copied())
        .map(wide)
        .collect();
    let pointers: Vec<_> = paths.iter().map(|field| field.as_ptr()).collect();
    // Channel, filter, and property paths are terminated buffers kept live through their calls.
    let query = EventHandle::new(unsafe {
        EvtQuery(
            0,
            channel.as_ptr(),
            selector.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    })?;
    let context = EventHandle::new(unsafe {
        EvtCreateRenderContext(
            pointers.len() as u32,
            pointers.as_ptr(),
            EvtRenderContextValues,
        )
    })?;
    let mut partial = false;
    for index in 0..=limit {
        let mut raw = 0;
        let mut count = 0;
        // Windows has one writable event slot and count, and the query stays on this thread.
        if unsafe { EvtNext(query.0, 1, &mut raw, 100, 0, &mut count) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                return Ok(if partial {
                    Availability::Partial
                } else {
                    Availability::Complete
                });
            }
            return if index == 0 {
                Err(error)
            } else {
                Ok(Availability::Partial)
            };
        }
        let event = EventHandle::new(raw)?;
        if index == limit {
            return Ok(Availability::Limited);
        }
        partial |= count != 1 || !render(&context, &event, paths.len()).is_some_and(&mut read);
    }
    Ok(Availability::Limited)
}

fn render(context: &EventHandle, event: &EventHandle, count_expected: usize) -> Option<Event> {
    let mut buffer = [0_u64; 1024];
    let capacity = mem::size_of_val(&buffer);
    let base = buffer.as_mut_ptr().cast::<u8>();
    let mut used = 0;
    let mut count = 0;
    // Both handles are live, and the writable counters and aligned buffer outlive the render call.
    if unsafe {
        EvtRender(
            context.0,
            event.0,
            EvtRenderEventValues,
            capacity as u32,
            base.cast(),
            &mut used,
            &mut count,
        )
    } == 0
    {
        return None;
    }
    let headers = count_expected * mem::size_of::<EVT_VARIANT>();
    if count as usize != count_expected || !(headers..=capacity).contains(&(used as usize)) {
        return None;
    }
    // The successful render initialized the checked number of aligned variants.
    let values = unsafe { slice::from_raw_parts(base.cast::<EVT_VARIANT>(), count_expected) };
    if values[1].Type != EvtVarTypeUInt16 as u32
        || values[2].Type != EvtVarTypeUInt64 as u32
        || values[3].Type != EvtVarTypeFileTime as u32
    {
        return None;
    }
    let string = |value: &EVT_VARIANT| {
        if value.Type != EvtVarTypeString as u32 {
            return None;
        }
        // The exact scalar string tag selects this pointer. Validate it inside the render buffer.
        let address = unsafe { value.Anonymous.StringVal }.addr();
        let offset = address.checked_sub(base.addr())?;
        if offset < headers || offset >= used as usize || !offset.is_multiple_of(2) {
            return None;
        }
        // The returned string storage is bounded by the initialized, aligned render buffer.
        let units = unsafe {
            slice::from_raw_parts(base.add(offset).cast::<u16>(), (used as usize - offset) / 2)
        };
        let end = units.iter().position(|&unit| unit == 0)?;
        String::from_utf16(&units[..end]).ok()
    };
    // The scalar tags above establish these exact union members.
    let (id, record, ticks) = unsafe {
        (
            values[1].Anonymous.UInt16Val,
            values[2].Anonymous.UInt64Val,
            values[3].Anonymous.FileTimeVal,
        )
    };
    let time = OffsetDateTime::from_unix_timestamp_nanos(
        (i128::from(ticks) - 116_444_736_000_000_000) * 100,
    )
    .ok()?;
    let level = (values[4].Type == EvtVarTypeByte as u32).then(|| {
        // Byte is active under the exact scalar tag.
        unsafe { values[4].Anonymous.ByteVal }
    });
    let fields = values[HEADER.len()..]
        .iter()
        .map(|value| {
            if value.Type == EvtVarTypeUInt32 as u32 || value.Type == EvtVarTypeHexInt32 as u32 {
                // Both tags represent an unsigned 32-bit value in the same member.
                return Some(Field::Number(unsafe { value.Anonymous.UInt32Val }));
            }
            if value.Type == EvtVarTypeBoolean as u32 {
                // The scalar Boolean tag selects this initialized BOOL member.
                return Some(Field::Boolean(unsafe { value.Anonymous.BooleanVal } != 0));
            }
            string(value).map(Field::Text)
        })
        .collect();
    Some(Event {
        provider: string(&values[0])?,
        id,
        key: EventKey { record, time },
        level,
        fields,
    })
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}
