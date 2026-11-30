use std::collections::BTreeMap;
use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1};

pub struct Adapter {
    pub name: String,
    pub dedicated_bytes: usize,
}

pub fn adapters() -> BTreeMap<(u32, u32), Adapter> {
    // This factory and its adapters stay on the sampling thread. We only read descriptions.
    let Ok(factory) = (unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }) else {
        return BTreeMap::new();
    };
    let mut names = BTreeMap::new();
    for index in 0..32 {
        // The factory and adapter are live COM objects owned by these wrappers.
        let Ok(adapter) = (unsafe { factory.EnumAdapters1(index) }) else {
            break;
        };
        let Ok(description) = (unsafe { adapter.GetDesc1() }) else {
            continue;
        };
        let end = description
            .Description
            .iter()
            .position(|&value| value == 0)
            .unwrap_or(description.Description.len());
        let name = String::from_utf16_lossy(&description.Description[..end]);
        let luid = description.AdapterLuid;
        if !name.trim().is_empty() {
            names.insert(
                (luid.HighPart as u32, luid.LowPart),
                Adapter {
                    name,
                    dedicated_bytes: description.DedicatedVideoMemory,
                },
            );
        }
    }
    names
}
