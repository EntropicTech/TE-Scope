use std::{io, marker::PhantomData, ptr, rc::Rc, slice};

use windows_sys::Win32::System::Performance::{
    PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_NO_INSTANCE, PDH_CSTATUS_VALID_DATA,
    PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_MORE_DATA, PdhAddEnglishCounterW,
    PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW, PdhOpenQueryW,
    PdhRemoveCounter,
};

const MAX_BUFFER_BYTES: usize = 1024 * 1024;
// Defined in pdh.h. Keep native units (seconds, transfers/sec, percent).
const PDH_FMT_NOSCALE: u32 = 0x0000_1000;
const COUNTER_FORMAT: u32 = PDH_FMT_DOUBLE | PDH_FMT_NOSCALE;
const COUNTER_PATHS: [&str; 4] = [
    r"\Processor Information(*)\% Processor Time",
    r"\PhysicalDisk(*)\Avg. Disk sec/Transfer",
    r"\PhysicalDisk(*)\Disk Transfers/sec",
    r"\GPU Engine(*)\Utilization Percentage",
];

#[derive(serde::Serialize, serde::Deserialize)]
pub struct CounterValue {
    pub instance: String,
    pub value: f64,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct CounterFrame {
    pub cpu: Option<Vec<CounterValue>>,
    pub disk_latency: Option<Vec<CounterValue>>,
    pub disk_transfers: Option<Vec<CounterValue>>,
    pub gpu_engines: Option<Vec<CounterValue>>,
    pub gpu_memory: Option<Vec<CounterValue>>,
}

/// A live PDH query owned by a single sampling thread.
pub struct CounterSampler {
    query: isize,
    counters: [Option<isize>; COUNTER_PATHS.len()],
    gpu_memory: Option<isize>,
    memory_requested: bool,
    has_previous_collection: bool,
    buffer: Vec<u64>,
    _thread: PhantomData<Rc<()>>,
}

impl CounterSampler {
    pub fn new() -> io::Result<Self> {
        let mut query = 0;
        // A null data source selects local live counters. PDH writes the handle to a live slot.
        let status = unsafe { PdhOpenQueryW(ptr::null(), 0, &mut query) };
        if status != 0 {
            return Err(io::Error::other(format!(
                "PdhOpenQueryW failed ({status:#010x})"
            )));
        }

        let counters = COUNTER_PATHS.map(|path| add_counter(query, path));

        Ok(Self {
            query,
            counters,
            gpu_memory: None,
            memory_requested: false,
            has_previous_collection: false,
            buffer: Vec::new(),
            _thread: PhantomData,
        })
    }

    pub fn sample(&mut self, gpu_memory: bool) -> CounterFrame {
        if gpu_memory != self.memory_requested {
            self.memory_requested = gpu_memory;
            if gpu_memory {
                self.gpu_memory =
                    add_counter(self.query, r"\GPU Adapter Memory(*)\Dedicated Usage");
            } else if let Some(counter) = self.gpu_memory.take() {
                // This optional counter belongs to this live query and is no longer used.
                unsafe { PdhRemoveCounter(counter) };
            }
        }
        // The query remains live and is accessed exclusively on the owning thread.
        let status = unsafe { PdhCollectQueryData(self.query) };
        let was_ready = self.has_previous_collection;
        self.has_previous_collection = status == 0;
        if status != 0 || !was_ready {
            return CounterFrame::default();
        }

        let [cpu, disk_latency, disk_transfers, gpu_engines] = self
            .counters
            .map(|counter| counter.and_then(|counter| read_counter(counter, &mut self.buffer)));
        CounterFrame {
            cpu,
            disk_latency,
            disk_transfers,
            gpu_engines,
            gpu_memory: self
                .gpu_memory
                .and_then(|counter| read_counter(counter, &mut self.buffer)),
        }
    }
}

fn add_counter(query: isize, path: &str) -> Option<isize> {
    let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut counter = 0;
    // The caller owns the live query on this thread. The path is NUL terminated and the
    // output slot is writable. The query owns every successfully added counter.
    let status = unsafe { PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) };
    (status == 0).then_some(counter)
}

impl Drop for CounterSampler {
    fn drop(&mut self) {
        // This is the sole owner, on the creating thread. PDH closes all child handles with it.
        unsafe { PdhCloseQuery(self.query) };
    }
}

fn read_counter(counter: isize, buffer: &mut Vec<u64>) -> Option<Vec<CounterValue>> {
    const { assert!(align_of::<u64>() >= align_of::<PDH_FMT_COUNTERVALUE_ITEM_W>()) };

    let mut bytes = 0;
    let mut count = 0;
    // The counter belongs to the live query on this thread. A null buffer and zero byte
    // length request the required size, which PDH only guarantees for a size probe.
    let status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            COUNTER_FORMAT,
            &mut bytes,
            &mut count,
            ptr::null_mut(),
        )
    };
    match status {
        PDH_CSTATUS_NO_INSTANCE => return Some(Vec::new()),
        0 if count == 0 => return Some(Vec::new()),
        PDH_MORE_DATA if (1..=MAX_BUFFER_BYTES).contains(&(bytes as usize)) => (),
        _ => return None,
    }

    let words = (bytes as usize).div_ceil(size_of::<u64>());
    if words > buffer.len() {
        buffer.resize(words, 0);
    }
    let capacity = buffer.len() * size_of::<u64>();
    bytes = capacity as u32;
    // The same live counter is used with aligned, writable storage of the supplied byte length.
    let status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            COUNTER_FORMAT,
            &mut bytes,
            &mut count,
            buffer.as_mut_ptr().cast(),
        )
    };
    match status {
        0 if bytes as usize <= capacity => parse_items(buffer, bytes as usize, count as usize),
        PDH_CSTATUS_NO_INSTANCE => Some(Vec::new()),
        _ => None,
    }
}

fn parse_items(buffer: &[u64], bytes: usize, count: usize) -> Option<Vec<CounterValue>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let items_bytes = count.checked_mul(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>())?;
    if items_bytes > bytes {
        return None;
    }

    let start = buffer.as_ptr().cast::<u8>();
    // On success PDH initialized `count` array entries at the aligned buffer start. The
    // checked length fits the allocation, which remains borrowed for the lifetime of the slice.
    let items =
        unsafe { slice::from_raw_parts(start.cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(), count) };
    let values: Vec<_> = items
        .iter()
        .filter_map(|item| {
            if !matches!(
                item.FmtValue.CStatus,
                PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA
            ) {
                return None;
            }
            // Successful double formatting with a valid status initializes the union's double field.
            let value = unsafe { item.FmtValue.Anonymous.doubleValue };
            if !value.is_finite() || value < 0.0 {
                return None;
            }
            let offset = item.szName.addr().checked_sub(start.addr())?;
            if offset < items_bytes || offset >= bytes || !offset.is_multiple_of(align_of::<u16>())
            {
                return None;
            }
            let length_bound = (bytes - offset) / size_of::<u16>();
            // PDH stores each NUL-terminated name inside this buffer. Check the returned address
            // and bound all reads by the allocation, retaining provenance from its base pointer.
            let name = unsafe { start.add(offset).cast::<u16>() };
            let length = (0..length_bound).find(|&i| {
                // The pointer is aligned and `i` is in bounds. The C string initializes each
                // code unit through its terminator, and the search stops there.
                unsafe { name.add(i).read() == 0 }
            })?;
            // The preceding search established that the name units are initialized and in bounds.
            let instance = String::from_utf16_lossy(unsafe { slice::from_raw_parts(name, length) });
            (!instance.is_empty()).then_some(CounterValue { instance, value })
        })
        .collect();

    (!values.is_empty()).then_some(values)
}
