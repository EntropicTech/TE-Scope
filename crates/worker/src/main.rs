#![forbid(unsafe_code)]

use optimizer_core::{CheckStatus, DismCheck, Health, ScanRecord, run_dism_repair};
use optimizer_windows::{
    DISM_REPAIR_RECORD, PRIVATE_STATE_DIRECTORY, SCAN_ATTEMPT_RECORD, SCAN_RECORD,
    SMART_TEST_RECORD, checks, dism::Dism, drivers, manual, profile, state_directory, storage,
};

mod smart_test;
use std::{
    env,
    fs::{File, OpenOptions},
    io,
    os::windows::fs::OpenOptionsExt,
    path::Path,
    process::ExitCode,
};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [command] if command == "probe" => {
            Dism::load().map(|_| println!("System32 DISM exports available"))
        }
        [command] if command == "scan" => scan(),
        [command] if command == "repair-dism" => repair_dism(),
        [command, disk] if command == "smart-short" => disk
            .to_str()
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Expected a decimal Windows disk number",
                )
            })
            .and_then(run_smart_test),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: te-optimizer-worker <probe|scan|repair-dism|smart-short DISK>",
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn servicing_lock(directory: &Path) -> io::Result<File> {
    // The installer provisions this directory. An exclusive handle serializes worker runs
    // across Windows sessions and is released even if the process is interrupted.
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(directory.join(PRIVATE_STATE_DIRECTORY).join("scan.lock"))
}

fn full_dism_scan() -> DismCheck {
    match Dism::load().map(Dism::scan_online_image) {
        Ok((health, hresult)) => DismCheck {
            health,
            hresult: Some(hresult),
        },
        Err(_) => DismCheck {
            health: Health::Inconclusive,
            hresult: None,
        },
    }
}

fn repair_dism() -> io::Result<()> {
    manual::require_interactive_session()?;
    let directory = state_directory()?;
    let path = directory.join(DISM_REPAIR_RECORD);
    let _lock = servicing_lock(&directory)?;
    let report = run_dism_repair(
        |report| report.save(&path),
        full_dism_scan,
        manual::confirm_dism_repair,
        || {
            Dism::load()
                .map(Dism::restore_online_image)
                .unwrap_or_default()
        },
    )?;
    if report.state.requires_attention() {
        return Err(io::Error::other("Review the DISM repair result"));
    }
    Ok(())
}

fn run_smart_test(disk: u32) -> io::Result<()> {
    manual::require_interactive_session()?;
    let directory = state_directory()?;
    let _lock = servicing_lock(&directory)?;
    smart_test::run(disk, &directory.join(SMART_TEST_RECORD))
}

fn scan() -> io::Result<()> {
    let directory = state_directory()?;
    let attempt = directory.join(SCAN_ATTEMPT_RECORD);
    let _lock = servicing_lock(&directory)?;
    let mut record = ScanRecord::started();
    record.save(&attempt)?;
    record.drivers = Some(drivers::collect());
    record.storage = Some(storage::collect());
    record.profile = Some(profile::collect());
    record.save(&attempt)?;

    record.sfc = Some(checks::verify_system_files());
    record.save(&attempt)?;
    if let Ok(drives) = checks::fixed_ntfs_drives() {
        record.volumes = Some(Vec::new());
        for drive in drives {
            record
                .volumes
                .as_mut()
                .expect("volume discovery succeeded")
                .push(checks::check_volume(drive));
            record.save(&attempt)?;
        }
    }
    let result = full_dism_scan();
    record.finish(result.health, result.hresult);
    record.save(&directory.join(SCAN_RECORD))?;
    println!("{}", record.health.summary());
    if record.health == Health::Inconclusive
        || record
            .sfc
            .as_ref()
            .is_some_and(|check| check.status == CheckStatus::Inconclusive)
        || record.volumes.as_ref().is_none_or(|volumes| {
            volumes
                .iter()
                .any(|volume| volume.result.status == CheckStatus::Inconclusive)
        })
    {
        return Err(io::Error::other(
            "One or more read-only checks were inconclusive",
        ));
    }
    Ok(())
}
