use optimizer_windows::{CpuTimes, PhysicalMemory, dism::Dism, state_directory};

#[test]
fn windows_exposes_the_required_inbox_dism_symbols() {
    Dism::load().expect("load the DISM library from System32 and resolve scan and restore APIs");
}

#[test]
fn native_dashboard_sources_are_available() {
    let memory = PhysicalMemory::read().unwrap();
    assert!(memory.total_bytes > 0);
    assert!(memory.available_bytes <= memory.total_bytes);
    CpuTimes::read().unwrap();
    assert!(state_directory().unwrap().is_absolute());
}

#[test]
fn priority_driver_inventory_is_bounded_and_has_consistent_dates() {
    let inventory = optimizer_windows::drivers::collect();
    assert!(!inventory.devices.is_empty());
    assert!(inventory.devices.len() <= 256);
    for device in inventory.devices {
        if device.age_days.is_some() {
            assert!(device.package_date.is_some());
        }
    }
}
