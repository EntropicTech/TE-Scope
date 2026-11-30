use optimizer_core::{bugchecks::Analysis, timeline::ImageName};
use std::{
    ffi::OsString,
    fs,
    io::{self, Read},
    os::windows::{ffi::OsStringExt, fs::MetadataExt, io::AsRawHandle, process::CommandExt},
    path::{Component, Path, PathBuf, Prefix},
    process::{Command, Stdio},
    ptr, thread,
    time::SystemTime,
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_SUCCESS, WAIT_OBJECT_0, WAIT_TIMEOUT},
        Storage::{
            FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
            Packaging::Appx::{GetPackagePathByFullName, GetPackagesByPackageFamily},
        },
        System::{
            JobObjects::AssignProcessToJobObject,
            Threading::{CREATE_NO_WINDOW, WaitForSingleObject},
        },
        UI::{
            Shell::{FOLDERID_Windows, ShellExecuteW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
    core::w,
};

const DUMP_SCAN_LIMIT: usize = 1024;
pub const RECENT_DUMP_LIMIT: usize = 20;

#[derive(Default)]
pub struct DumpList {
    pub files: Vec<DumpFile>,
    pub partial: bool,
}

pub struct DumpFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub modified: Option<SystemTime>,
}

pub fn standard_dumps() -> io::Result<DumpList> {
    crate::known_folder(&FOLDERID_Windows).map(|windows| find_standard_dumps(&windows))
}

fn find_standard_dumps(windows: &Path) -> DumpList {
    let mut list = DumpList::default();
    let minidumps = windows.join("Minidump");
    // Inspect only the standard locations and never traverse redirected directories.
    let entries = fs::symlink_metadata(&minidumps).and_then(|info| {
        if info.is_dir() && info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            fs::read_dir(&minidumps)
        } else {
            Err(io::ErrorKind::Unsupported.into())
        }
    });
    match entries {
        Ok(entries) => {
            for (index, entry) in entries.enumerate() {
                if index == DUMP_SCAN_LIMIT {
                    list.partial = true;
                    break;
                }
                match entry {
                    Ok(entry) => {
                        let path = entry.path();
                        if is_dump(&path) {
                            add_dump(path, &mut list);
                        }
                    }
                    Err(_) => list.partial = true,
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => list.partial = true,
    }
    let newest_first = |left: &DumpFile, right: &DumpFile| {
        right
            .modified
            .cmp(&left.modified)
            .then_with(|| left.path.cmp(&right.path))
    };
    list.files.sort_unstable_by(newest_first);
    list.files.truncate(RECENT_DUMP_LIMIT);
    add_dump(windows.join("MEMORY.DMP"), &mut list);
    list.files.sort_unstable_by(newest_first);
    list
}

fn add_dump(path: PathBuf, list: &mut DumpList) {
    match fs::symlink_metadata(&path) {
        Ok(info)
            if info.is_file() && info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 =>
        {
            list.files.push(DumpFile {
                path,
                bytes: info.len(),
                modified: info.modified().ok(),
            });
        }
        Ok(info) if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => list.partial = true,
    }
}

fn is_dump(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"))
}

fn app_alias(name: &str) -> io::Result<PathBuf> {
    crate::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
        .map(|local| local.join("Microsoft").join("WindowsApps").join(name))
}

pub fn windbg_available() -> bool {
    app_alias("WinDbgX.exe").is_ok_and(|path| fs::symlink_metadata(path).is_ok())
}

pub fn install_windbg() -> io::Result<()> {
    let winget = app_alias("winget.exe")?;
    match Command::new(winget)
        .args([
            "install",
            "--id",
            "Microsoft.WinDbg",
            "--exact",
            "--source",
            "winget",
        ])
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(io::Error::other(format!("WinGet finished with {status}"))),
        Err(_) => open_debugger_help(),
    }
}

pub fn open_debugger_help() -> io::Result<()> {
    // The verb and Microsoft URL are fixed terminated strings.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            w!("open"),
            w!("https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/"),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(io::Error::other("Could not open Microsoft’s WinDbg page"))
    }
}

pub fn analyze_dump(path: &Path) -> io::Result<()> {
    if !is_dump(path)
        || !path.is_absolute()
        || !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select a local .dmp file",
        ));
    }
    if !fs::File::open(path)?.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select a local .dmp file",
        ));
    }
    let symbols = crate::user_state_directory()?.join("Symbols");
    fs::create_dir_all(&symbols)?;
    let mut symbol_path = std::ffi::OsString::from("srv*");
    symbol_path.push(symbols);
    symbol_path.push("*https://msdl.microsoft.com/download/symbols");
    Command::new(app_alias("WinDbgX.exe")?)
        .args(["-Q", "-y"])
        .arg(symbol_path)
        .arg("-z")
        .arg(path)
        .args(["-c", "!analyze -v"])
        .spawn()
        .map(|_| ())
}

fn console_debugger() -> io::Result<PathBuf> {
    crate::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFilesX86)
        .and_then(|root| validate_debugger(root.join(r"Windows Kits\10\Debuggers\x64\cdb.exe")))
        .or_else(|_| packaged_console_debugger())
}

fn validate_debugger(path: PathBuf) -> io::Result<PathBuf> {
    let info = fs::symlink_metadata(&path)?;
    if !info.is_file() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "The installed Windows debugger could not be validated.",
        ));
    }
    Ok(path)
}

fn packaged_console_debugger() -> io::Result<PathBuf> {
    let mut names = [ptr::null_mut(); 16];
    let mut buffer = [0_u16; 2048];
    let mut count = names.len() as u32;
    let mut length = buffer.len() as u32;
    // The family literal is terminated. Both buffers and their counts remain
    // live and writable for this synchronous call.
    let status = unsafe {
        GetPackagesByPackageFamily(
            w!("Microsoft.WinDbg_8wekyb3d8bbwe"),
            &mut count,
            names.as_mut_ptr(),
            &mut length,
            buffer.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let names = names
        .get(..count as usize)
        .ok_or(io::ErrorKind::InvalidData)?;
    let base = buffer.as_ptr().addr();
    let buffer = buffer
        .get(..length as usize)
        .ok_or(io::ErrorKind::InvalidData)?;
    let package = names
        .iter()
        .filter_map(|name| {
            let offset = name.addr().checked_sub(base)?;
            if !offset.is_multiple_of(size_of::<u16>()) {
                return None;
            }
            let name = buffer.get(offset / size_of::<u16>()..)?;
            let end = name.iter().position(|&unit| unit == 0)?;
            windbg_x64_version(&String::from_utf16(&name[..end]).ok()?)
                .map(|version| (version, &name[..=end]))
        })
        .max_by_key(|(version, _)| *version)
        .map(|(_, name)| name)
        .ok_or(io::ErrorKind::NotFound)?;

    let mut path = vec![0_u16; 32_768];
    let mut length = path.len() as u32;
    // The package name includes its terminator within the live query buffer.
    // The path allocation and length stay writable until the call returns.
    let status =
        unsafe { GetPackagePathByFullName(package.as_ptr(), &mut length, path.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let path = path
        .get(..length as usize)
        .and_then(|path| path.strip_suffix(&[0]))
        .filter(|path| !path.contains(&0))
        .ok_or(io::ErrorKind::InvalidData)?;
    let path = PathBuf::from(OsString::from_wide(path));
    if !path.is_absolute()
        || !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    validate_debugger(path.join("amd64").join("cdb.exe"))
}

fn windbg_x64_version(name: &str) -> Option<[u16; 4]> {
    let version = name
        .strip_prefix("Microsoft.WinDbg_")?
        .strip_suffix("_x64__8wekyb3d8bbwe")?;
    let mut fields = version.split('.');
    let mut version = [0; 4];
    for part in &mut version {
        *part = fields.next()?.parse().ok()?;
    }
    fields.next().is_none().then_some(version)
}

pub fn console_debugger_available() -> bool {
    console_debugger().is_ok()
}

pub fn summarize_reported_dump(
    dump: &crate::bugchecks::ReportedDump,
    expected: Option<u32>,
) -> io::Result<Analysis> {
    const OUTPUT_LIMIT: u64 = 256 * 1024;
    const TIMEOUT_MS: u32 = 45_000;
    let path = dump.checked_path()?;
    let cdb = console_debugger()?;
    let directory = cdb.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let symbols = crate::user_state_directory()?.join("Symbols");
    let job = crate::gpu_sensor_host::kill_on_close_job()?;
    let mut child = Command::new(&cdb)
        .current_dir(directory)
        .args(["-sins", "-sicv", "-nosqm", "-noshell", "-netsyms:no", "-y"])
        .arg(symbols)
        .args(["-c", ".bugcheck; !analyze -v; q"])
        .arg("-z")
        .arg(path)
        .env_remove("_NT_DEBUGGER_EXTENSION_PATH")
        .env_remove("_NT_SOURCE_PATH")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // Each owned handle stays valid during synchronous job assignment.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        let error = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let output = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("Debugger output pipe unavailable"))?;
    let reader = thread::Builder::new()
        .name("read-crash-analysis".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            output.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes)?;
            Ok::<_, io::Error>(bytes)
        })?;
    // The child owns this process handle across the bounded background wait.
    let wait = unsafe { WaitForSingleObject(child.as_raw_handle(), TIMEOUT_MS) };
    let wait_error = io::Error::last_os_error();
    drop(job);
    match wait {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "The local debugger reached its 45-second limit.",
            ));
        }
        _ => return Err(wait_error),
    }
    let bytes = reader
        .join()
        .map_err(|_| io::Error::other("Could not read debugger output"))??;
    if !child.wait()?.success() || bytes.len() as u64 > OUTPUT_LIMIT {
        return Err(io::Error::other(
            "The local debugger failed or exceeded its output limit.",
        ));
    }
    matching_analysis(&String::from_utf8_lossy(&bytes), expected)
}

fn matching_analysis(output: &str, expected: Option<u32>) -> io::Result<Analysis> {
    let analysis = parse_debugger(output);
    if analysis.code.is_none() || expected.is_some_and(|code| analysis.code != Some(code)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The debugger did not return a stop code matching the available incident evidence.",
        ));
    }
    Ok(analysis)
}

fn parse_debugger(output: &str) -> Analysis {
    fn hex(value: &str) -> Option<u64> {
        let value = value.trim();
        let value = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .unwrap_or(value);
        if let Some((high, low)) = value.split_once('`') {
            if high.len() == 8 && low.len() == 8 {
                return Some(
                    (u64::from_str_radix(high, 16).ok()? << 32)
                        | u64::from_str_radix(low, 16).ok()?,
                );
            }
            return None;
        }
        (value.len() <= 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(value, 16).ok())
            .flatten()
    }
    let mut result = Analysis::default();
    let mut conflicting_code = false;
    for line in output.lines().map(str::trim) {
        if let Some(value) = line
            .strip_prefix("BUGCHECK_CODE:")
            .or_else(|| line.strip_prefix("Bugcheck code "))
        {
            if let Some(code) = hex(value)
                .and_then(|code| u32::try_from(code).ok())
                .filter(|code| *code != 0)
            {
                conflicting_code |= result.code.is_some_and(|known| known != code);
                result.code = Some(code);
            }
        } else if let Some(values) = line.strip_prefix("Arguments ") {
            for (parameter, value) in result
                .parameters
                .iter_mut()
                .zip(values.split_ascii_whitespace())
            {
                if parameter.is_none() {
                    *parameter = hex(value);
                }
            }
        } else if let Some(value) = line.strip_prefix("IMAGE_NAME:") {
            result.module = ImageName::parse(value.trim());
        } else if line.starts_with("WRONG_SYMBOLS")
            || line.starts_with("***** Kernel symbols are WRONG")
            || line.starts_with("*** ERROR: Symbol file could not be found")
        {
            result.reported_symbol_problem = true;
        } else if let Some((name, value)) = line.split_once(':') {
            let index = match name {
                "BUGCHECK_P1" => 0,
                "BUGCHECK_P2" => 1,
                "BUGCHECK_P3" => 2,
                "BUGCHECK_P4" => 3,
                _ => continue,
            };
            if let Some(value) = hex(value) {
                result.parameters[index] = Some(value);
            }
        }
    }
    if conflicting_code {
        result.code = None;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::FileTimes, time::Duration};

    #[test]
    fn recognizes_only_the_x64_main_windbg_package() {
        assert_eq!(
            windbg_x64_version("Microsoft.WinDbg_1.2611.4001.0_x64__8wekyb3d8bbwe"),
            Some([1, 2611, 4001, 0])
        );
        for name in [
            "Microsoft.WinDbg_1.2611.4001.0_arm64__8wekyb3d8bbwe",
            "Microsoft.WinDbg_1.2611.4001.0_neutral_~_8wekyb3d8bbwe",
            "Microsoft.WinDbg_1.2611.4001.0_x64_en-us_8wekyb3d8bbwe",
            "Microsoft.WinDbg_1.2611.4001.0_x64__otherpublisher",
            "Microsoft.WinDbg_1.2611.4001_x64__8wekyb3d8bbwe",
        ] {
            assert!(windbg_x64_version(name).is_none(), "{name}");
        }
    }

    #[test]
    fn debugger_summary_preserves_stop_code_and_allowlisted_fields() {
        let output = [
            "Bugcheck code 0000009F",
            "Arguments 00000000`00000003 fffff800`aaaaaaaa 00000000`00000000 00000000`00000001",
            "BUGCHECK_CODE:  9f",
            "BUGCHECK_P1: 3",
            "BUGCHECK_P3: 0",
            "IMAGE_NAME:  example-driver.sys",
            "PROCESS_NAME:  private-app.exe",
            r"STACK_TEXT:  D:\Users\Fixture\Private\local.dmp",
        ]
        .join("\r\n");
        let summary = matching_analysis(&output, Some(0x9f)).unwrap();
        assert_eq!(summary.code, Some(0x9f));
        assert_eq!(
            summary.parameters,
            [Some(3), Some(0xffff_f800_aaaa_aaaa), Some(0), Some(1)]
        );
        assert_eq!(
            summary.module.as_ref().map(ImageName::as_str),
            Some("example-driver.sys")
        );
        assert!(!summary.reported_symbol_problem);
        let rendered = format!("{summary:?}");
        assert!(!rendered.contains("private-app.exe"));
        assert!(!rendered.contains("local.dmp"));
    }

    #[test]
    fn debugger_summary_preserves_uncertainty_and_requires_a_matching_stop_code() {
        let output = [
            "BUGCHECK_CODE: 124",
            "BUGCHECK_P1: +0",
            "BUGCHECK_P2: error",
            "BUGCHECK_P3: 0",
            "BUGCHECK_P4: 11111111111111111",
            r"IMAGE_NAME: D:\Users\Fixture\private.sys",
            "*** ERROR: Symbol file could not be found",
        ]
        .join("\n");
        let summary = matching_analysis(&output, None).unwrap();
        assert_eq!(summary.parameters, [None, None, Some(0), None]);
        assert!(summary.module.is_none());
        assert!(summary.reported_symbol_problem);

        for result in [
            matching_analysis(&output, Some(0x9f)),
            matching_analysis("Bugcheck code 124\nBUGCHECK_CODE: 9f", Some(0x9f)),
            matching_analysis("BUGCHECK_CODE: 0", None),
        ] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn standard_locations_list_recent_dumps_and_keep_the_system_dump() {
        let root = std::env::temp_dir().join(format!(
            "te-dumps-{}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        fs::create_dir(&root).unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = Fixture(root);
        assert!(find_standard_dumps(&root.0).files.is_empty());
        assert!(!find_standard_dumps(&root.0).partial);

        let mini = root.0.join("Minidump");
        fs::create_dir(&mini).unwrap();
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let write = |path, offset: u64| {
            fs::write(&path, b"metadata fixture").unwrap();
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_times(FileTimes::new().set_modified(start + Duration::from_secs(offset)))
                .unwrap();
        };
        write(root.0.join("MEMORY.DMP"), 0);
        write(root.0.join("other.dmp"), 100);
        write(mini.join("notes.txt"), 100);
        for i in 1..=RECENT_DUMP_LIMIT + 1 {
            write(mini.join(format!("{i:02}.DmP")), i as u64);
        }
        fs::create_dir(mini.join("folder.dmp")).unwrap();
        write(mini.join("folder.dmp").join("nested.dmp"), 100);

        let list = find_standard_dumps(&root.0);
        assert!(!list.partial);
        assert_eq!(list.files.len(), RECENT_DUMP_LIMIT + 1);
        assert_eq!(list.files[0].path, mini.join("21.DmP"));
        assert_eq!(list.files[0].bytes, 16);
        assert_eq!(list.files[RECENT_DUMP_LIMIT - 1].path, mini.join("02.DmP"));
        assert_eq!(
            list.files[RECENT_DUMP_LIMIT].path,
            root.0.join("MEMORY.DMP")
        );

        fs::rename(&mini, root.0.join("MovedMinidump")).unwrap();
        fs::write(&mini, b"not a directory").unwrap();
        let list = find_standard_dumps(&root.0);
        assert!(list.partial);
        assert_eq!(list.files.len(), 1);
    }
}
