use optimizer_core::{CheckResult, CheckStatus, VolumeCheck, classify_chkdsk, classify_sfc};
use std::{
    ffi::OsString,
    io::{self, Read},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    ptr,
};
use windows_sys::Win32::{
    Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW},
    System::{
        SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
        WindowsProgramming::DRIVE_FIXED,
    },
};

const OUTPUT_LIMIT: usize = 64 * 1024;

pub fn verify_system_files() -> CheckResult {
    check("sfc.exe", "/verifyonly", classify_sfc)
}

pub fn fixed_ntfs_drives() -> io::Result<Vec<char>> {
    // The return value is a bit mask for drive letters A through Z.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((b'A'..=b'Z')
        .filter(|letter| mask & (1 << (letter - b'A')) != 0)
        .filter(|letter| is_fixed_ntfs(*letter))
        .map(char::from)
        .collect())
}

fn is_fixed_ntfs(letter: u8) -> bool {
    let root = [u16::from(letter), b':' as u16, b'\\' as u16, 0];
    let mut filesystem = [0_u16; 32];
    // The root is NUL terminated. The only requested output is the filesystem name.
    (unsafe {
        GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED
            && GetVolumeInformationW(
                root.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            ) != 0
    }) && filesystem.starts_with(&[b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16, 0])
}

pub fn check_volume(drive: char) -> VolumeCheck {
    let result = if drive.is_ascii_uppercase() && is_fixed_ntfs(drive as u8) {
        check("chkdsk.exe", &format!("{drive}:"), classify_chkdsk)
    } else {
        CheckResult {
            status: CheckStatus::Inconclusive,
            exit_code: None,
            windows_error: None,
        }
    };
    VolumeCheck { drive, result }
}

fn check(
    executable: &str,
    argument: &str,
    classify: fn(&str, Option<i32>) -> CheckStatus,
) -> CheckResult {
    match run(executable, argument) {
        Ok((output, exit_code)) => CheckResult {
            status: classify(&output, exit_code),
            exit_code,
            windows_error: None,
        },
        Err(error) => CheckResult {
            status: CheckStatus::Inconclusive,
            exit_code: None,
            windows_error: error.raw_os_error(),
        },
    }
}

fn run(executable: &str, argument: &str) -> io::Result<(String, Option<i32>)> {
    let mut child = Command::new(system_directory()?.join(executable))
        .arg(argument)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = child.stdout.take().expect("stdout was piped");
    // Drain to EOF so a noisy child cannot deadlock or grow the worker's memory.
    let mut tail = Vec::with_capacity(OUTPUT_LIMIT);
    let mut buffer = [0; 4096];
    let captured = (|| -> io::Result<()> {
        loop {
            let count = output.read(&mut buffer)?;
            if count == 0 {
                return Ok(());
            }
            let excess = (tail.len() + count).saturating_sub(OUTPUT_LIMIT);
            tail.drain(..excess);
            tail.extend_from_slice(&buffer[..count]);
        }
    })();
    drop(output);
    let status = child.wait()?;
    captured?;
    let (pairs, _) = tail.as_chunks::<2>();
    let text = if pairs.iter().take(256).filter(|pair| pair[1] == 0).count() > 8
        || tail.starts_with(&[0xff, 0xfe])
    {
        let units: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&tail).into_owned()
    };
    Ok((
        text.replace('\0', "")
            .trim_start_matches('\u{feff}')
            .to_owned(),
        status.code(),
    ))
}

fn system_directory() -> io::Result<PathBuf> {
    let mut directory = [0_u16; 32768];
    // Windows writes at most the supplied number of UTF-16 code units.
    let length =
        unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if length == 0 || length >= directory.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&directory[..length])))
}
