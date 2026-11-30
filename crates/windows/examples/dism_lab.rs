#![forbid(unsafe_code)]

use optimizer_core::{Health, ScanRecord};
use optimizer_windows::dism::Dism;
use std::{env, fs, io, os::windows::fs::OpenOptionsExt, path::PathBuf};

fn main() -> io::Result<()> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let [lab, mode] = arguments.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: dism_lab <absolute lab directory> <check|scan>",
        ));
    };
    let scan_image = match mode.to_str() {
        Some("check") => false,
        Some("scan") => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected check or scan",
            ));
        }
    };
    let lab = PathBuf::from(lab);
    let image = lab.join("image");
    let expected = fs::canonicalize(&lab)?.join("image");
    let windows = fs::canonicalize(image.join("Windows"))?;
    if !lab.is_absolute()
        || !lab.join("image.applied").is_file()
        || fs::canonicalize(&image)? != expected
        || windows != expected.join("Windows")
        || !windows.join("System32/config/SOFTWARE").is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected the applied disposable image under the lab directory",
        ));
    }
    let _lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(lab.join("scan.lock"))?;
    let record_path = lab.join("component-store.json");
    let mut record = ScanRecord::started();
    record.save(&record_path)?;
    let log = lab.join("image-health.log");
    let progress = lab.join("image-health.progress");
    let scratch = lab.join("scratch");
    let result = Dism::load()
        .and_then(|dism| dism.check_lab_image(&image, scan_image, &log, &scratch, &progress));
    let (health, status) = match result {
        Ok(result) => result,
        Err(error) => {
            record.finish(Health::Inconclusive, None);
            record.save(&record_path)?;
            return Err(error);
        }
    };
    record.finish(health, Some(status));
    record.save(&record_path)?;
    println!("{health:?} (0x{:08X})", status as u32);
    if health == Health::Inconclusive {
        return Err(io::Error::other("The DISM lab result was inconclusive"));
    }
    Ok(())
}
