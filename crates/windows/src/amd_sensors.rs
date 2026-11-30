//! Read-only ADLX hardware sensors using the base interfaces in AMD's ADLX SDK.

use std::{
    ffi::CStr,
    ptr::{self, NonNull},
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};

#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct GpuSensors {
    pub usage: Option<f64>,
    pub core_mhz: Option<f64>,
    pub memory_mhz: Option<f64>,
    pub temp_c: Option<f64>,
    pub hotspot_c: Option<f64>,
    pub board_w: Option<f64>,
    pub fan_rpm: Option<f64>,
    pub voltage_mv: Option<f64>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Adapter {
    pub id: i32,
    pub name: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Sample {
    pub adapters: Arc<[Adapter]>,
    pub id: i32,
    pub sensors: GpuSensors,
}

pub(crate) struct AmdSensors {
    // Destruction order matters. The runtime is terminated after all interfaces are released.
    devices: Vec<Device>,
    monitor: Reference<Monitor>,
    _runtime: Runtime,
    adapters: Arc<[Adapter]>,
}

struct Device {
    adapter: Adapter,
    discrete: bool,
    gpu: Reference<Gpu>,
    support: [bool; 10],
}

impl AmdSensors {
    pub fn adapters(&self) -> &[Adapter] {
        &self.adapters
    }

    pub fn open() -> Option<Self> {
        let (runtime, system) = Runtime::open()?;
        let mut monitor = ptr::null_mut();
        let mut list = ptr::null_mut();
        // The system singleton is valid until runtime termination, and both out slots
        // will hold a reference-counted interface on success.
        let monitor = unsafe {
            let status = ((*system.as_ref().table).monitor)(system.as_ptr(), &mut monitor);
            Reference::from_result(status, monitor)?
        };
        let list = unsafe {
            let status = ((*system.as_ref().table).list)(system.as_ptr(), &mut list);
            Reference::from_result(status, list)?
        };
        let mut devices = Self::devices(&list, &monitor);
        if devices.is_empty() {
            return None;
        }
        devices.sort_by_key(|device| (!device.discrete, device.adapter.id));
        let adapters = devices
            .iter()
            .map(|device| device.adapter.clone())
            .collect();
        Some(Self {
            devices,
            monitor,
            _runtime: runtime,
            adapters,
        })
    }

    fn devices(list: &Reference<GpuList>, monitor: &Reference<Monitor>) -> Vec<Device> {
        let mut devices = Vec::new();
        // The acquired list and monitor remain live on this thread throughout enumeration.
        let first = unsafe { (list.table().begin)(list.ptr()) };
        let end = unsafe { (list.table().end)(list.ptr()) };
        for index in (first..end).take(32) {
            let mut gpu = ptr::null_mut();
            // Only bounded indices from the list and a writable output slot are passed.
            let Some(gpu) = (unsafe {
                let status = (list.table().at_gpu)(list.ptr(), index, &mut gpu);
                Reference::from_result(status, gpu)
            }) else {
                continue;
            };
            let mut kind = 0;
            let mut id = 0;
            let mut name = ptr::null();
            let mut support = ptr::null_mut();
            // These getters borrow the live interface and write only to the matching scalar
            // or pointer outputs. The name belongs to the GPU and is copied while it is live.
            let Some((adapter, discrete, supported)) = (unsafe {
                let table = gpu.table();
                if (table.id)(gpu.ptr(), &mut id) != 0
                    || (table.name)(gpu.ptr(), &mut name) != 0
                    || name.is_null()
                {
                    None
                } else {
                    let name = CStr::from_ptr(name).to_string_lossy().into_owned();
                    let discrete = (table.kind)(gpu.ptr(), &mut kind) == 0 && kind == 2;
                    let status = (monitor.table().support)(monitor.ptr(), gpu.ptr(), &mut support);
                    Reference::from_result(status, support).map(|support| {
                        let supported = support.table().checks.map(|check| {
                            let mut value = 0;
                            check(support.ptr(), &mut value) == 0 && value != 0
                        });
                        (Adapter { id, name }, discrete, supported)
                    })
                }
            }) else {
                continue;
            };
            if supported.iter().any(|&supported| supported) {
                devices.push(Device {
                    adapter,
                    discrete,
                    gpu,
                    support: supported,
                });
            }
        }
        devices
    }

    pub fn sample(&self, selected: Option<i32>) -> Sample {
        let device = self
            .devices
            .iter()
            .find(|device| Some(device.adapter.id) == selected)
            .unwrap_or(&self.devices[0]);
        let mut metrics = ptr::null_mut();
        // Both interfaces and the output slot are live. Success transfers one metrics reference.
        let metrics = unsafe {
            let status =
                (self.monitor.table().current)(self.monitor.ptr(), device.gpu.ptr(), &mut metrics);
            Reference::from_result(status, metrics)
        };
        let sensors = metrics.map_or_else(GpuSensors::default, |metrics| {
            let t = metrics.table();
            let integer = |supported: bool, read: Getter<Metrics, i32>| {
                let mut value = 0;
                // The getter is from this live metrics object's vtable and writes one i32.
                (supported && unsafe { read(metrics.ptr(), &mut value) } == 0 && value >= 0)
                    .then(|| f64::from(value))
            };
            let number = |supported: bool, read: Getter<Metrics, f64>| {
                let mut value = 0.0;
                // The getter is from this live metrics object's vtable and writes one f64.
                (supported && unsafe { read(metrics.ptr(), &mut value) } == 0 && value.is_finite())
                    .then_some(value)
            };
            let [
                usage,
                core,
                memory,
                temp,
                hotspot,
                _,
                board,
                fan,
                _,
                voltage,
            ] = device.support;
            GpuSensors {
                usage: number(usage, t.usage).filter(|value| (0.0..=100.0).contains(value)),
                core_mhz: integer(core, t.core_mhz),
                memory_mhz: integer(memory, t.memory_mhz),
                temp_c: number(temp, t.temp_c),
                hotspot_c: number(hotspot, t.hotspot_c),
                board_w: number(board, t.board_w).filter(|&value| value >= 0.0),
                fan_rpm: integer(fan, t.fan_rpm),
                voltage_mv: integer(voltage, t.voltage_mv),
            }
        });
        Sample {
            adapters: Arc::clone(&self.adapters),
            id: device.adapter.id,
            sensors,
        }
    }
}

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // This owns one reference to the fixed driver module, with no remaining interfaces.
        unsafe { FreeLibrary(self.0) };
    }
}

struct Runtime {
    terminate: unsafe extern "C" fn() -> i32,
    _library: Library,
}

type Export = unsafe extern "system" fn() -> isize;

impl Runtime {
    fn open() -> Option<(Self, NonNull<Interface<System>>)> {
        // Only the AMD driver DLL installed under the trusted Windows system directory is loaded.
        let module = unsafe {
            LoadLibraryExW(
                windows_sys::w!("amdadlx64.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return None;
        }
        let library = Library(module);
        // All names and C signatures are fixed by the ADLX SDK. The module remains loaded through termination.
        let (version, initialize, terminate) = unsafe {
            let version = GetProcAddress(module, c"ADLXQueryFullVersion".as_ptr().cast())?;
            let initialize = GetProcAddress(module, c"ADLXInitialize".as_ptr().cast())?;
            let terminate = GetProcAddress(module, c"ADLXTerminate".as_ptr().cast())?;
            (
                std::mem::transmute::<Export, unsafe extern "C" fn(*mut u64) -> i32>(version),
                std::mem::transmute::<
                    Export,
                    unsafe extern "C" fn(u64, *mut *mut Interface<System>) -> i32,
                >(initialize),
                std::mem::transmute::<Export, unsafe extern "C" fn() -> i32>(terminate),
            )
        };
        let mut full_version = 0;
        let mut system = ptr::null_mut();
        // Version and singleton outputs are writable, and only a successful initialization is owned here.
        if unsafe { version(&mut full_version) } != 0
            || unsafe { initialize(full_version, &mut system) } != 0
        {
            return None;
        }
        let runtime = Runtime {
            terminate,
            _library: library,
        };
        Some((runtime, NonNull::new(system)?))
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // The module is still loaded and its acquired interfaces have already been released.
        unsafe { (self.terminate)() };
    }
}

#[repr(C)]
struct Interface<V> {
    table: *const V,
}

struct Reference<V>(NonNull<Interface<V>>);

impl<V> Reference<V> {
    /// A successful call must supply an owned ADLX reference with a ref-counted vtable.
    unsafe fn from_result(status: i32, value: *mut Interface<V>) -> Option<Self> {
        (status == 0)
            .then(|| NonNull::new(value).map(Self))
            .flatten()
    }

    fn ptr(&self) -> *mut Interface<V> {
        self.0.as_ptr()
    }

    fn table(&self) -> &V {
        // An owned ADLX reference keeps its immutable vtable and the loaded module live.
        unsafe { &*self.0.as_ref().table }
    }
}

impl<V> Drop for Reference<V> {
    fn drop(&mut self) {
        // All ref-counted ADLX interfaces share the Acquire/Release prefix. This releases
        // the one reference acquired by the successful getter.
        unsafe {
            let table = self.0.as_ref().table.cast::<RefCounted>();
            ((*table).release)(self.ptr().cast());
        }
    }
}

// ABI prefixes from the ADLX SDK's ISystem.h and IPerformanceMonitoring.h.
// Unused entries retain one pointer-sized slot each.
type Getter<T, Out> = unsafe extern "system" fn(*mut Interface<T>, *mut Out) -> i32;
type PerGpu<T> = unsafe extern "system" fn(
    *mut Interface<Monitor>,
    *mut Interface<Gpu>,
    *mut *mut Interface<T>,
) -> i32;

#[repr(C)]
struct RefCounted {
    acquire: usize,
    release: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32,
    query_interface: usize,
}

#[repr(C)]
struct System {
    hybrid_type: usize,
    list: Getter<System, *mut Interface<GpuList>>,
    other_services: [usize; 7],
    monitor: Getter<System, *mut Interface<Monitor>>,
}

#[repr(C)]
struct GpuList {
    interface: RefCounted,
    size_and_empty: [usize; 2],
    begin: unsafe extern "system" fn(*mut Interface<GpuList>) -> u32,
    end: unsafe extern "system" fn(*mut Interface<GpuList>) -> u32,
    untyped_accessors: [usize; 4],
    at_gpu:
        unsafe extern "system" fn(*mut Interface<GpuList>, u32, *mut *mut Interface<Gpu>) -> i32,
}

#[repr(C)]
struct Gpu {
    interface: RefCounted,
    vendor_and_family: [usize; 2],
    kind: Getter<Gpu, i32>,
    is_external: usize,
    name: Getter<Gpu, *const std::ffi::c_char>,
    device_information: [usize; 10],
    id: Getter<Gpu, i32>,
}

#[repr(C)]
struct Monitor {
    interface: RefCounted,
    tracking_history_and_all_metrics: [usize; 15],
    current: PerGpu<Metrics>,
    system_and_fps: [usize; 2],
    support: PerGpu<Support>,
}

#[repr(C)]
struct Support {
    interface: RefCounted,
    checks: [Getter<Support, u8>; 10],
}

#[repr(C)]
struct Metrics {
    interface: RefCounted,
    timestamp: usize,
    usage: Getter<Metrics, f64>,
    core_mhz: Getter<Metrics, i32>,
    memory_mhz: Getter<Metrics, i32>,
    temp_c: Getter<Metrics, f64>,
    hotspot_c: Getter<Metrics, f64>,
    asic_power: usize,
    board_w: Getter<Metrics, f64>,
    fan_rpm: Getter<Metrics, i32>,
    vram_used: usize,
    voltage_mv: Getter<Metrics, i32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Requires a Windows PC with a supported AMD display driver and GPU"]
    fn reads_native_radeon_sensors() {
        let sampler = AmdSensors::open().expect("AMD Radeon sensors available");
        let current = sampler.sample(None);
        assert!(!current.adapters.is_empty());
        for adapter in current.adapters.iter() {
            let reading = sampler.sample(Some(adapter.id));
            assert_eq!(reading.id, adapter.id);
            println!("{}: {:?}", adapter.name, reading.sensors);
        }
        assert!(current.sensors.core_mhz.is_some());
    }
}
