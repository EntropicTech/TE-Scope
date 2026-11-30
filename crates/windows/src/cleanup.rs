//! Unelevated cleanup of a confirmed snapshot of user temp files and application caches.

use crate::work_control::WorkControl;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    time::{Duration, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
    Storage::FileSystem::*,
    System::Diagnostics::ToolHelp::*,
    UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData},
};

const AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const DELETE_BATCH_SIZE: usize = 64;

const VS_CODE: usize = 2;
const FIREFOX: usize = 3;
const APPLICATIONS: [(&str, &str); 4] = [
    ("Microsoft Edge", "msedge.exe"),
    ("Google Chrome", "chrome.exe"),
    ("Visual Studio Code", "Code.exe"),
    ("Firefox HTTP cache", "firefox.exe"),
];

pub struct Preview {
    pub groups: Vec<Group>,
}

pub struct Group {
    app: Option<usize>,
    pub label: &'static str,
    pub bytes: u64,
    pub partial: bool,
    pub running: bool,
    roots: Vec<PreviewRoot>,
    files: Vec<Candidate>,
}

pub struct PreviewRoot {
    pub path: PathBuf,
    pub status: RootStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootStatus {
    Checked,
    Missing,
    Unavailable,
    Partial,
    AppRunning,
}

pub struct PreviewFile<'a> {
    pub root: &'a Path,
    pub relative_path: &'a Path,
    pub bytes: u64,
}

impl Group {
    fn new(app: Option<usize>, label: &'static str, running: bool) -> Self {
        Self {
            app,
            label,
            bytes: 0,
            partial: false,
            running,
            roots: Vec::new(),
            files: Vec::new(),
        }
    }

    pub fn files(&self) -> usize {
        self.files.len()
    }

    pub fn roots(&self) -> &[PreviewRoot] {
        &self.roots
    }

    pub fn selected_by_default(&self) -> bool {
        self.app != Some(FIREFOX) && !self.running && !self.files.is_empty()
    }

    pub fn description(&self) -> &'static str {
        match self.app {
            None => "Old files in your Windows user temp folder.",
            Some(FIREFOX) => "Downloaded webpage resources that Firefox can fetch again.",
            Some(VS_CODE) => {
                "Rebuildable VS Code cache data. Project files and extensions stay in place."
            }
            _ => {
                "Downloaded webpage resources. Browser history, cookies, and passwords stay in place."
            }
        }
    }

    pub fn eligible_files(
        &self,
        offset: usize,
        limit: usize,
    ) -> impl Iterator<Item = PreviewFile<'_>> {
        self.files
            .iter()
            .skip(offset)
            .take(limit)
            .map(|file| PreviewFile {
                root: &self.roots[file.root].path,
                relative_path: &file.relative,
                bytes: file.identity.len,
            })
    }
}

struct Candidate {
    relative: PathBuf,
    identity: Identity,
    root: usize,
}

#[derive(PartialEq, Eq)]
struct Identity {
    volume: u32,
    index: u64,
    modified: u64,
    len: u64,
}

#[derive(Default)]
pub struct Outcome {
    pub label: &'static str,
    pub removed: usize,
    pub estimated_bytes: u64,
    pub skipped: usize,
}

pub fn preview(control: &WorkControl) -> io::Result<Preview> {
    check_preview(control)?;
    let local = crate::known_folder(&FOLDERID_LocalAppData)?;
    let roaming = crate::known_folder(&FOLDERID_RoamingAppData)?;
    let running = running_apps()?;
    let cutoff = SystemTime::now()
        .checked_sub(AGE)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut groups = Vec::with_capacity(APPLICATIONS.len() + 1);
    let mut temp = Group::new(None, "Temporary files", false);
    scan_root(&local.join("Temp"), cutoff, &mut temp, control)?;
    groups.push(temp);
    for (app, (label, _)) in APPLICATIONS.iter().enumerate() {
        let mut group = Group::new(Some(app), label, running[app]);
        let roots = match app {
            0 => profile_roots(
                &local.join("Microsoft").join("Edge").join("User Data"),
                false,
                &mut group.partial,
                control,
            )?,
            1 => profile_roots(
                &local.join("Google").join("Chrome").join("User Data"),
                false,
                &mut group.partial,
                control,
            )?,
            FIREFOX => profile_roots(
                &local.join(r"Mozilla\Firefox\Profiles"),
                true,
                &mut group.partial,
                control,
            )?,
            _ => vec![
                roaming.join("Code").join("Cache"),
                roaming.join("Code").join("CachedData"),
            ],
        };
        for root in roots {
            scan_root(&root, cutoff, &mut group, control)?;
        }
        groups.push(group);
    }
    Ok(Preview { groups })
}

fn check_preview(control: &WorkControl) -> io::Result<()> {
    if control.checkpoint() {
        Ok(())
    } else {
        Err(io::ErrorKind::Interrupted.into())
    }
}

fn profile_roots(
    base: &Path,
    firefox: bool,
    partial: &mut bool,
    control: &WorkControl,
) -> io::Result<Vec<PathBuf>> {
    check_preview(control)?;
    let mut roots = Vec::new();
    let _guards = match guard_dirs(base) {
        Ok(guards) => guards,
        Err(error) => {
            *partial |= error.kind() != io::ErrorKind::NotFound;
            return Ok(roots);
        }
    };
    match fs::read_dir(base) {
        Ok(entries) => {
            for entry in entries {
                check_preview(control)?;
                let Ok(entry) = entry else {
                    *partial = true;
                    continue;
                };
                if firefox {
                    match entry.file_type() {
                        Ok(kind) if kind.is_dir() => {
                            roots.push(entry.path().join(r"cache2\entries"))
                        }
                        Ok(_) => {}
                        Err(_) => *partial = true,
                    }
                    continue;
                }
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if name == "Default"
                    || name
                        .strip_prefix("Profile ")
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|ch| ch.is_ascii_digit()))
                {
                    roots.push(entry.path().join("Cache"));
                }
            }
        }
        Err(_) => *partial = true,
    }
    roots.sort_unstable();
    Ok(roots)
}

fn scan_root(
    root: &Path,
    cutoff: SystemTime,
    group: &mut Group,
    control: &WorkControl,
) -> io::Result<()> {
    check_preview(control)?;
    let status = if group.running {
        RootStatus::AppRunning
    } else {
        collect_candidates(root, cutoff, group, control)?
    };
    group.partial |= matches!(status, RootStatus::Partial | RootStatus::Unavailable);
    group.roots.push(PreviewRoot {
        path: root.to_owned(),
        status,
    });
    Ok(())
}

fn collect_candidates(
    root: &Path,
    cutoff: SystemTime,
    group: &mut Group,
    control: &WorkControl,
) -> io::Result<RootStatus> {
    let (_root_guards, entries) = match guard_dirs(root)
        .and_then(|guards| fs::read_dir(root).map(|entries| (guards, entries)))
    {
        Ok(opened) => opened,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(RootStatus::Missing),
        Err(_) => return Ok(RootStatus::Unavailable),
    };
    let root_index = group.roots.len();
    let firefox = group.app == Some(FIREFOX);
    // Retain validated ancestors along the current branch. No sibling paths are queued.
    let mut stack = vec![(entries, None)];
    let mut status = RootStatus::Checked;
    while let Some((entries, _guard)) = stack.last_mut() {
        check_preview(control)?;
        let Some(entry) = entries.next() else {
            stack.pop();
            continue;
        };
        let Ok((entry, metadata)) =
            entry.and_then(|entry| entry.metadata().map(|metadata| (entry, metadata)))
        else {
            status = RootStatus::Partial;
            continue;
        };
        if skip_metadata(metadata.file_attributes()) {
            status = RootStatus::Partial;
            continue;
        }
        if metadata.is_dir() {
            if !firefox {
                let path = entry.path();
                match guard_directory(&path)
                    .and_then(|guard| fs::read_dir(&path).map(|entries| (entries, Some(guard))))
                {
                    Ok(frame) => stack.push(frame),
                    Err(_) => status = RootStatus::Partial,
                }
            }
            continue;
        }
        if !metadata.is_file()
            || (firefox
                && !entry.file_name().to_str().is_some_and(|name| {
                    name.len() == 40 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                }))
        {
            continue;
        }
        let path = entry.path();
        let Ok(relative) = path.strip_prefix(root) else {
            status = RootStatus::Partial;
            continue;
        };
        match eligible_identity(&path, &metadata, cutoff) {
            Ok(Some(identity)) => {
                group.bytes = group.bytes.saturating_add(identity.len);
                group.files.push(Candidate {
                    relative: relative.to_owned(),
                    identity,
                    root: root_index,
                });
            }
            Ok(None) => {}
            Err(_) => status = RootStatus::Partial,
        }
    }
    Ok(status)
}

fn eligible_identity(
    path: &Path,
    metadata: &Metadata,
    cutoff: SystemTime,
) -> io::Result<Option<Identity>> {
    if path.extension().is_some_and(|extension| {
        ["dmp", "mdmp", "hdmp", "evtx", "etl", "wer", "log"]
            .iter()
            .any(|protected| extension.eq_ignore_ascii_case(protected))
    }) || metadata.modified()? > cutoff
    {
        return Ok(None);
    }
    // The enumeration establishes age. Verify the handle still agrees before previewing it.
    let identity = identity(&open_file(path, false)?)?;
    Ok(
        (identity.modified == metadata.last_write_time() && identity.len == metadata.len())
            .then_some(identity),
    )
}

pub fn clean(preview: Preview, selected: &[bool], control: &WorkControl) -> Vec<Outcome> {
    clean_with_apps(preview, selected, control, running_apps)
}

fn clean_with_apps(
    preview: Preview,
    selected: &[bool],
    control: &WorkControl,
    mut running_apps: impl FnMut() -> io::Result<[bool; APPLICATIONS.len()]>,
) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    for (group, &selected) in preview.groups.into_iter().zip(selected) {
        if !selected {
            continue;
        }
        let mut total = Outcome {
            label: group.label,
            ..Outcome::default()
        };
        if group.running {
            total.skipped = group.files.len();
            outcomes.push(total);
            continue;
        }
        for batch in group.files.chunks(DELETE_BATCH_SIZE) {
            // Recheck the owning application between small batches. On lookup failure,
            // retain the files and keep the counts for work already completed.
            if !control.checkpoint() {
                total.skipped = group.files.len() - total.removed;
                break;
            }
            if group
                .app
                .is_some_and(|app| !running_apps().is_ok_and(|apps| !apps[app]))
            {
                total.skipped += batch.len();
                continue;
            }
            for candidate in batch {
                if !control.cancelled()
                    && remove_candidate(&group.roots[candidate.root].path, candidate).is_ok()
                {
                    total.removed += 1;
                    total.estimated_bytes =
                        total.estimated_bytes.saturating_add(candidate.identity.len);
                } else {
                    total.skipped += 1;
                }
            }
        }
        outcomes.push(total);
    }
    outcomes
}

pub(crate) fn guard_dirs(path: &Path) -> io::Result<Vec<File>> {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || parts.next() != Some(Component::RootDir)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut current = PathBuf::from(prefix.as_os_str());
    current.push(r"\");
    let drive: Vec<u16> = current.as_os_str().encode_wide().chain([0]).collect();
    // The local root string is terminated and valid for the duration of the query.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != 3 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut handles = Vec::new();
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        current.push(name);
        handles.push(guard_directory(&current)?);
    }
    Ok(handles)
}

pub(crate) fn guard_directory(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || skip_metadata(meta.file_attributes()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub(crate) fn skip_metadata(attributes: u32) -> bool {
    attributes
        & (FILE_ATTRIBUTE_REPARSE_POINT
            | FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
}

fn open_file(path: &Path, delete: bool) -> io::Result<File> {
    // With delete access, omit write/delete sharing so a still-in-use file stays put.
    let access = FILE_READ_ATTRIBUTES | if delete { DELETE } else { 0 };
    let sharing = if delete {
        FILE_SHARE_READ
    } else {
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    };
    OpenOptions::new()
        .access_mode(access)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn identity(file: &File) -> io::Result<Identity> {
    // The structure contains only integer fields and FILETIME pairs.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // The handle is borrowed from the live File and the output is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if skip_metadata(info.dwFileAttributes)
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || info.nNumberOfLinks != 1
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let join = |high, low| (u64::from(high) << 32) | u64::from(low);
    Ok(Identity {
        volume: info.dwVolumeSerialNumber,
        index: join(info.nFileIndexHigh, info.nFileIndexLow),
        modified: join(
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
        ),
        len: join(info.nFileSizeHigh, info.nFileSizeLow),
    })
}

fn remove_candidate(root: &Path, candidate: &Candidate) -> io::Result<()> {
    let path = root.join(&candidate.relative);
    // Hold ancestors open without delete sharing until the selected file is deleted.
    let _guards = guard_dirs(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let file = open_file(&path, true)?;
    if identity(&file)? != candidate.identity {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // This call applies to the validated open file, with a live disposition buffer.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn running_apps() -> io::Result<[bool; APPLICATIONS.len()]> {
    // Toolhelp returns a snapshot handle owned by this call.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // All fields in PROCESSENTRY32W are integers or a UTF-16 array, so zero is
    // valid before initializing dwSize as required by Toolhelp.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = [false; APPLICATIONS.len()];
    // Windows fills the initialized process entry through the live snapshot handle.
    let mut ok = unsafe { Process32FirstW(raw, &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        for (index, (_, exe)) in APPLICATIONS.iter().enumerate() {
            found[index] |= name.eq_ignore_ascii_case(exe);
        }
        // The same snapshot and writable entry are still live.
        ok = unsafe { Process32NextW(raw, &mut entry) };
    }
    let status = io::Error::last_os_error();
    // This call owns the snapshot and closes it exactly once.
    unsafe { CloseHandle(raw) };
    if status.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        Ok(found)
    } else {
        Err(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::FileTimes;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let name = format!(
                "te-cleanup-{}-{}",
                std::process::id(),
                time::OffsetDateTime::now_utc().unix_timestamp_nanos()
            );
            let directory = std::env::temp_dir().join(name);
            fs::create_dir(&directory).unwrap();
            Self(directory)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_aged(path: &Path) {
        fs::write(path, b"cache").unwrap();
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(
                FileTimes::new().set_modified(SystemTime::now() - AGE - Duration::from_secs(60)),
            )
            .unwrap();
    }

    fn fixture_preview(root: &Path) -> Group {
        let mut group = Group::new(None, "Fixture", false);
        scan_root(
            root,
            SystemTime::now() - AGE,
            &mut group,
            &WorkControl::default(),
        )
        .unwrap();
        group
    }

    #[test]
    fn preview_and_cleanup_keep_new_files_and_skip_changed_and_shared_files() {
        let fixture = Fixture::new();
        let old = fixture.0.join("old");
        let changed = fixture.0.join("changed");
        let locked = fixture.0.join("locked");
        let new = fixture.0.join("new");
        let dump = fixture.0.join("crash.DMP");
        let report = fixture.0.join("crash.wer");
        for path in [&old, &changed, &locked, &dump, &report] {
            write_aged(path);
        }
        fs::write(&new, b"recent").unwrap();
        let plan = fixture_preview(&fixture.0);
        assert_eq!(plan.files(), 3);
        assert_eq!(plan.bytes, 15);
        assert!(old.is_file() && changed.is_file() && locked.is_file());
        fs::write(&changed, b"updated").unwrap();
        let _lock = File::options()
            .write(true)
            .share_mode(FILE_SHARE_READ)
            .open(&locked)
            .unwrap();
        let results = clean(
            Preview { groups: vec![plan] },
            &[true],
            &WorkControl::default(),
        );
        assert_eq!(results[0].removed, 1);
        assert_eq!(results[0].estimated_bytes, 5);
        assert_eq!(results[0].skipped, 2);
        assert!(!old.exists());
        assert!(changed.is_file() && locked.is_file() && new.is_file() && dump.is_file());
        assert!(report.is_file());
    }

    #[test]
    fn firefox_preview_lists_exact_cache_entries_and_leaves_other_profile_data() {
        let fixture = Fixture::new();
        let base = fixture.0.join("Profiles");
        let profile = base.join("test.default-release");
        let root = profile.join(r"cache2\entries");
        fs::create_dir_all(&root).unwrap();
        let allowed_name = "A".repeat(40);
        let allowed = root.join(&allowed_name);
        let locked = root.join("B".repeat(40));
        let changed = root.join("C".repeat(40));
        let recent = root.join("D".repeat(40));
        let unrelated = root.join("other-data");
        let cookies = profile.join("cookies.sqlite");
        let index = profile.join(r"cache2\index");
        for file in [&allowed, &locked, &changed, &unrelated, &cookies, &index] {
            write_aged(file);
        }
        fs::write(&recent, b"new").unwrap();
        let mut partial = false;
        let control = WorkControl::default();
        assert_eq!(
            profile_roots(&base, true, &mut partial, &control).unwrap(),
            vec![root.clone()]
        );
        assert!(!partial);
        let scan = |running| {
            let mut group = Group::new(Some(FIREFOX), "Firefox HTTP cache", running);
            scan_root(&root, SystemTime::now() - AGE, &mut group, &control).unwrap();
            group
        };
        let running = scan(true);
        assert_eq!(running.roots[0].status, RootStatus::AppRunning);
        assert_eq!(running.files(), 0);
        let group = scan(false);
        assert!(!group.selected_by_default());
        assert_eq!(group.roots[0].path, root);
        assert_eq!(group.files(), 3);
        let rows = group.eligible_files(0, 25).collect::<Vec<_>>();
        assert_eq!(rows.iter().map(|row| row.bytes).sum::<u64>(), group.bytes);
        assert!(
            rows.iter()
                .any(|row| row.relative_path == Path::new(&allowed_name))
        );
        assert!(allowed.is_file());
        fs::write(&changed, b"updated").unwrap();
        let _lock = File::options()
            .write(true)
            .share_mode(FILE_SHARE_READ)
            .open(&locked)
            .unwrap();
        let result = clean_with_apps(
            Preview {
                groups: vec![group],
            },
            &[true],
            &control,
            || Ok([false; APPLICATIONS.len()]),
        );
        assert_eq!((result[0].removed, result[0].skipped), (1, 2));
        assert!(!allowed.exists());
        assert!(
            [locked, changed, recent, unrelated, cookies, index]
                .iter()
                .all(|file| file.is_file())
        );
    }

    #[test]
    fn preview_skips_junctions_and_cleanup_respects_selection() {
        let fixture = Fixture::new();
        let root = fixture.0.join("cache");
        let outside = fixture.0.join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        let protected = outside.join("keep");
        let cache = root.join("cache-file");
        write_aged(&protected);
        write_aged(&cache);
        let junction = root.join("junction");
        // The synthetic paths come only from this test's own temporary directory.
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "could not create the test junction"
        );
        let group = fixture_preview(&root);
        assert_eq!(group.files(), 1);
        let file = group.eligible_files(0, 1).next().unwrap();
        assert_eq!(file.root.join(file.relative_path), cache);
        assert!(group.partial);
        let results = clean(
            Preview {
                groups: vec![group],
            },
            &[false],
            &WorkControl::default(),
        );
        assert!(results.is_empty());
        assert!(cache.is_file() && protected.is_file());
        fs::remove_dir(junction).unwrap();
    }

    #[test]
    fn cleanup_rejects_a_new_junction_to_the_original_file() {
        let fixture = Fixture::new();
        let root = fixture.0.join("cache");
        let nested = root.join("nested");
        let moved = fixture.0.join("moved");
        fs::create_dir_all(&nested).unwrap();
        write_aged(&nested.join("cache-file"));
        let group = fixture_preview(&root);
        assert_eq!(group.files(), 1);
        fs::rename(&nested, &moved).unwrap();
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&nested)
            .arg(&moved)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "could not create the test junction"
        );
        assert!(remove_candidate(&group.roots[0].path, &group.files[0]).is_err());
        assert!(moved.join("cache-file").is_file());
        fs::remove_dir(nested).unwrap();
    }

    #[test]
    fn preview_reaches_deep_files_after_large_directories() {
        let fixture = Fixture::new();
        for index in 0..10_005 {
            File::create(fixture.0.join(format!("recent-{index:05}"))).unwrap();
        }
        let mut nested = fixture.0.join("z-last");
        for _ in 0..15 {
            nested.push("nested");
        }
        fs::create_dir_all(&nested).unwrap();
        write_aged(&nested.join("old-cache"));
        write_aged(&nested.join("protected.ETL"));
        let external = fixture.0.join("recent-00000");
        write_aged(&external);
        fs::hard_link(&external, nested.join("hard-link")).unwrap();

        let group = fixture_preview(&fixture.0);
        assert_eq!(group.files(), 1);
        assert_eq!(group.bytes, 5);
        assert!(
            group
                .eligible_files(0, 1)
                .next()
                .unwrap()
                .relative_path
                .ends_with("old-cache")
        );
        assert!(nested.join("protected.ETL").exists());
        assert!(external.exists() && nested.join("hard-link").exists());
    }

    #[test]
    fn profile_discovery_visits_all_supported_profiles() {
        let fixture = Fixture::new();
        for index in 1..=260 {
            fs::create_dir(fixture.0.join(format!("Profile {index}"))).unwrap();
        }
        fs::create_dir(fixture.0.join("Default")).unwrap();
        let mut partial = false;
        let control = WorkControl::default();
        let roots = profile_roots(&fixture.0, false, &mut partial, &control).unwrap();
        assert_eq!(roots.len(), 261);
        assert!(roots.contains(&fixture.0.join(r"Profile 260\Cache")));
        assert!(!partial);
        control.cancel();
        assert_eq!(
            profile_roots(&fixture.0, false, &mut partial, &control)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn cleanup_rechecks_the_app_after_a_minimized_pause() {
        use std::{sync::mpsc, thread};

        let fixture = Fixture::new();
        let candidate = fixture.0.join("cached-file");
        write_aged(&candidate);
        let control = WorkControl::default();
        let mut group = Group::new(Some(VS_CODE), "Fixture cache", false);
        scan_root(&fixture.0, SystemTime::now() - AGE, &mut group, &control).unwrap();
        assert_eq!(group.files(), 1);
        control.set_paused(true);
        let (sent, received) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                let outcomes = clean_with_apps(
                    Preview {
                        groups: vec![group],
                    },
                    &[true],
                    &control,
                    || {
                        let mut running = [false; APPLICATIONS.len()];
                        running[VS_CODE] = true;
                        Ok(running)
                    },
                );
                sent.send(outcomes).unwrap();
            });
            let minimized = received.recv_timeout(Duration::from_millis(30));
            control.set_paused(false);
            assert!(matches!(minimized, Err(mpsc::RecvTimeoutError::Timeout)));
            let outcomes = received.recv().unwrap();
            assert_eq!((outcomes[0].removed, outcomes[0].skipped), (0, 1));
        });
        assert!(candidate.exists());
    }
}
