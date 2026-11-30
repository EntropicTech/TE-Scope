//! On-demand, read-only sizing from Windows directory metadata.

use crate::{
    cleanup::{guard_directory, guard_dirs, skip_metadata},
    work_control::WorkControl,
};
use std::{
    cmp::Reverse,
    fs::{self, File, ReadDir},
    io,
    ops::Range,
    os::windows::fs::MetadataExt,
    path::{Component, PathBuf, Prefix},
    ptr,
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives},
    System::WindowsProgramming::DRIVE_FIXED,
    UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW},
};

pub struct Scan {
    pub root: PathBuf,
    pub directories: DirectoryTree,
    pub files: FileIndex,
    pub volume: Volume,
    pub coverage: Coverage,
    pub completed_at: SystemTime,
    pub elapsed: Duration,
}

pub struct DirectoryTree {
    records: Vec<DirectoryRecord>,
    names: String,
    children: Vec<usize>,
}

// Names and child lists occupy contiguous ranges in the shared buffers. The root's
// parent is itself. Before finish(), children_end and file_count count direct entries.
#[derive(Default)]
struct DirectoryRecord {
    parent: usize,
    name_end: usize,
    children_end: usize,
    subtree_end: usize,
    file_count: usize,
    directly_in_folder: u64,
    logical_bytes: u64,
}

pub struct Directory<'a> {
    pub name: &'a str,
    pub parent: Option<usize>,
    pub children: &'a [usize],
    pub file_count: usize,
    pub directly_in_folder: u64,
    pub logical_bytes: u64,
}

impl DirectoryTree {
    fn new() -> Self {
        Self {
            records: vec![DirectoryRecord::default()],
            names: String::new(),
            children: Vec::new(),
        }
    }

    pub fn folder_count(&self) -> usize {
        self.records.len()
    }

    pub fn directory(&self, index: usize) -> Directory<'_> {
        let record = &self.records[index];
        Directory {
            name: name_at(&self.records, &self.names, index),
            parent: (index != 0).then_some(record.parent),
            children: &self.children[child_start(&self.records, index)..record.children_end],
            file_count: record.file_count,
            directly_in_folder: record.directly_in_folder,
            logical_bytes: record.logical_bytes,
        }
    }

    fn push_child(&mut self, parent: usize, name: &str) -> usize {
        let index = self.records.len();
        self.names.push_str(name);
        self.records[parent].children_end += 1;
        self.records.push(DirectoryRecord {
            parent,
            name_end: self.names.len(),
            ..DirectoryRecord::default()
        });
        index
    }

    fn finish(&mut self, control: &WorkControl) {
        let mut start = 0;
        for (i, record) in self.records.iter_mut().enumerate() {
            if i % 1024 == 0 {
                control.checkpoint();
            }
            record.subtree_end = i + 1;
            record.logical_bytes = record.directly_in_folder;
            let count = record.children_end;
            record.children_end = start;
            start += count;
        }
        self.children.resize(start, 0);

        // The walk adds directories in depth-first order, so a subtree occupies a
        // contiguous range. Roll up its endpoint and totals while filling child lists.
        for i in (1..self.records.len()).rev() {
            if i % 1024 == 0 {
                control.checkpoint();
            }
            let child = &self.records[i];
            let (parent_index, subtree_end, file_count, bytes) = (
                child.parent,
                child.subtree_end,
                child.file_count,
                child.logical_bytes,
            );
            let parent = &mut self.records[parent_index];
            self.children[parent.children_end] = i;
            parent.children_end += 1;
            parent.subtree_end = parent.subtree_end.max(subtree_end);
            parent.file_count += file_count;
            parent.logical_bytes = parent.logical_bytes.saturating_add(bytes);
        }
        let records = &self.records;
        for (i, record) in records.iter().enumerate() {
            if i % 1024 == 0 {
                control.checkpoint();
            }
            self.children[child_start(records, i)..record.children_end].sort_unstable_by(
                |&a, &b| {
                    records[b]
                        .logical_bytes
                        .cmp(&records[a].logical_bytes)
                        .then_with(|| {
                            name_at(records, &self.names, a).cmp(name_at(records, &self.names, b))
                        })
                        .then_with(|| a.cmp(&b))
                },
            );
        }
        self.names.shrink_to_fit();
        self.records.shrink_to_fit();
    }
}

fn previous_end(
    records: &[DirectoryRecord],
    index: usize,
    end: impl FnOnce(&DirectoryRecord) -> usize,
) -> usize {
    index
        .checked_sub(1)
        .map_or(0, |before| end(&records[before]))
}

fn name_at<'a>(records: &[DirectoryRecord], names: &'a str, index: usize) -> &'a str {
    &names[previous_end(records, index, |record| record.name_end)..records[index].name_end]
}

fn child_start(records: &[DirectoryRecord], index: usize) -> usize {
    previous_end(records, index, |record| record.children_end)
}

#[derive(Default)]
pub struct FileIndex {
    records: Vec<FileRecord>,
    names: String,
}

struct FileRecord {
    logical_bytes: u64,
    folder: usize,
    name: Range<usize>,
}

pub struct FileEntry<'a> {
    pub logical_bytes: u64,
    pub folder: usize,
    pub name: &'a str,
}

pub struct FileSelection(Vec<usize>);

impl FileIndex {
    /// Build the sorted selection once for the folder currently being browsed.
    /// The scan root uses the full index directly.
    pub fn select_folder(&self, tree: &DirectoryTree, folder: usize) -> Option<FileSelection> {
        if folder == 0 {
            return None;
        }
        let record = &tree.records[folder];
        let subtree = folder..record.subtree_end;
        let mut order = Vec::with_capacity(record.file_count);
        if record.file_count > 0 {
            order.extend(
                self.records
                    .iter()
                    .enumerate()
                    .filter(|(_, file)| subtree.contains(&file.folder))
                    .map(|(index, _)| index)
                    .take(record.file_count),
            );
        }
        Some(FileSelection(order))
    }

    pub fn page<'a>(
        &'a self,
        selection: Option<&'a FileSelection>,
        offset: usize,
        limit: usize,
    ) -> impl Iterator<Item = FileEntry<'a>> {
        let count = selection.map_or(self.records.len(), |selection| selection.0.len());
        (offset..count.min(offset.saturating_add(limit))).map(move |position| {
            let index = selection.map_or(position, |selection| selection.0[position]);
            let file = &self.records[index];
            FileEntry {
                logical_bytes: file.logical_bytes,
                folder: file.folder,
                name: &self.names[file.name.clone()],
            }
        })
    }

    fn push(&mut self, folder: usize, name: &str, logical_bytes: u64) {
        let start = self.names.len();
        self.names.push_str(name);
        self.records.push(FileRecord {
            logical_bytes,
            folder,
            name: start..self.names.len(),
        });
    }

    fn finish(&mut self, control: &WorkControl) {
        let mut keys = 0_usize;
        self.records.sort_unstable_by_key(|file| {
            if keys.is_multiple_of(4096) {
                control.checkpoint();
            }
            keys = keys.wrapping_add(1);
            (Reverse(file.logical_bytes), file.name.start)
        });
        self.records.shrink_to_fit();
        self.names.shrink_to_fit();
    }
}

pub struct Volume {
    pub drive: char,
    pub available_bytes: Option<u64>,
    pub recycle_bin_bytes: Option<u64>,
}

#[derive(Default)]
pub struct Coverage {
    pub entries: usize,
    pub unavailable: usize,
    pub links_or_placeholders: usize,
    pub cancelled: bool,
}

struct Frame {
    entries: ReadDir,
    node: usize,
    _guard: Option<File>,
}

fn drive_root(letter: u8) -> [u16; 4] {
    [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0]
}

pub fn fixed_drives() -> io::Result<Vec<char>> {
    // GetLogicalDrives takes no pointers and returns a bit mask for A through Z.
    let drives = unsafe { GetLogicalDrives() };
    if drives == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((b'A'..=b'Z')
        .filter(|letter| drives & (1 << (*letter - b'A')) != 0)
        .filter(|letter| {
            let root = drive_root(*letter);
            // The root is NUL-terminated and live for the duration of the query.
            unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
        })
        .map(char::from)
        .collect())
}

fn volume(letter: u8) -> Volume {
    let root = drive_root(letter);
    let mut available = 0;
    // The root and writable byte count live through this call. Other outputs are optional.
    let has_free = unsafe {
        GetDiskFreeSpaceExW(
            root.as_ptr(),
            &mut available,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != 0;
    let mut bin = SHQUERYRBINFO {
        cbSize: size_of::<SHQUERYRBINFO>() as u32,
        i64Size: 0,
        i64NumItems: 0,
    };
    // The initialized structure has the required size and is writable for the synchronous call.
    let has_bin = unsafe { SHQueryRecycleBinW(root.as_ptr(), &mut bin) } >= 0;
    Volume {
        drive: char::from(letter),
        available_bytes: has_free.then_some(available),
        recycle_bin_bytes: has_bin.then(|| u64::try_from(bin.i64Size).ok()).flatten(),
    }
}

pub fn scan(
    root: PathBuf,
    control: &WorkControl,
    mut progress: impl FnMut(usize),
) -> io::Result<Scan> {
    let started = Instant::now();
    let Some(Component::Prefix(prefix)) = root.components().next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose a folder on a fixed local drive.",
        ));
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Choose a folder on a fixed local drive.",
        ));
    };
    let _root_guards = guard_dirs(&root)?;
    let entries = fs::read_dir(&root)?;
    let volume = volume(letter);
    let mut directories = DirectoryTree::new();
    let mut frames = vec![Frame {
        entries,
        node: 0,
        _guard: None,
    }];
    let mut coverage = Coverage::default();
    let mut files = FileIndex::default();
    let mut last_progress = started;
    while let Some(frame) = frames.last_mut() {
        if !control.checkpoint() {
            coverage.cancelled = true;
            break;
        }
        let Some(entry) = frame.entries.next() else {
            frames.pop();
            continue;
        };
        coverage.entries += 1;
        if last_progress.elapsed() >= Duration::from_millis(250) {
            progress(coverage.entries);
            last_progress = Instant::now();
        }
        let Ok((entry, metadata)) =
            entry.and_then(|entry| entry.metadata().map(|meta| (entry, meta)))
        else {
            coverage.unavailable += 1;
            continue;
        };
        if skip_metadata(metadata.file_attributes()) {
            coverage.links_or_placeholders += 1;
            continue;
        }
        let node = frame.node;
        if metadata.is_dir() {
            let path = entry.path();
            let Ok((guard, entries)) = guard_directory(&path)
                .and_then(|guard| fs::read_dir(&path).map(|entries| (guard, entries)))
            else {
                coverage.unavailable += 1;
                continue;
            };
            let index = directories.push_child(node, &entry.file_name().to_string_lossy());
            frames.push(Frame {
                entries,
                node: index,
                _guard: Some(guard),
            });
        } else if metadata.is_file() {
            let logical_bytes = metadata.len();
            let folder = &mut directories.records[node];
            folder.directly_in_folder = folder.directly_in_folder.saturating_add(logical_bytes);
            folder.file_count += 1;
            files.push(node, &entry.file_name().to_string_lossy(), logical_bytes);
        }
    }
    drop(frames);
    drop(_root_guards);
    directories.finish(control);
    files.finish(control);
    Ok(Scan {
        root,
        directories,
        files,
        volume,
        coverage,
        completed_at: SystemTime::now(),
        elapsed: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::windows::fs::OpenOptionsExt, process::Command};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_LIST_DIRECTORY,
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "te-disk-usage-{}-{}",
                std::process::id(),
                time::OffsetDateTime::now_utc().unix_timestamp_nanos()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn scans_logical_bytes_and_skips_junctions_and_inaccessible_directories() {
        let fixture = Fixture::new();
        let root = fixture.0.join("root");
        let outside = fixture.0.join("outside");
        let nested = root.join("数据");
        let locked = root.join("locked");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::create_dir(&locked).unwrap();
        fs::write(root.join("large"), [0; 64]).unwrap();
        fs::write(nested.join("small"), [0; 8]).unwrap();
        fs::hard_link(nested.join("small"), root.join("hard-link")).unwrap();
        fs::write(outside.join("sentinel"), [0; 100]).unwrap();
        let junction = root.join("junction");
        assert!(
            Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&junction)
                .arg(&outside)
                .output()
                .unwrap()
                .status
                .success()
        );
        let _lock = File::options()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&locked)
            .unwrap();
        let result = scan(root, &WorkControl::default(), |_| {}).unwrap();
        let root = result.directories.directory(0);
        assert_eq!(root.logical_bytes, 80);
        assert_eq!(root.directly_in_folder, 72);
        assert_eq!(result.directories.directory(root.children[0]).name, "数据");
        let first = result.files.page(None, 0, 1).next().unwrap();
        assert_eq!(first.logical_bytes, 64);
        assert_eq!(first.name, "large");
        assert_eq!(root.file_count, 3);
        assert_eq!(result.coverage.links_or_placeholders, 1);
        assert_eq!(result.coverage.unavailable, 1);
        assert!(scan(junction.clone(), &WorkControl::default(), |_| {}).is_err());
        fs::remove_dir(junction).unwrap();
        assert!(outside.join("sentinel").is_file());
        assert!(skip_metadata(FILE_ATTRIBUTE_OFFLINE));
        assert!(skip_metadata(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS));
    }

    #[test]
    fn cancelled_scan_keeps_a_navigable_snapshot() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("child")).unwrap();
        fs::write(fixture.0.join("file"), [0; 8]).unwrap();
        let control = WorkControl::default();
        control.cancel();
        let stopped = scan(fixture.0.clone(), &control, |_| {}).unwrap();
        assert!(stopped.coverage.cancelled);
        assert!(stopped.directories.directory(0).children.is_empty());
        let complete = scan(fixture.0.clone(), &WorkControl::default(), |_| {}).unwrap();
        assert!(!complete.coverage.cancelled);
        assert_eq!(complete.directories.directory(0).logical_bytes, 8);
        assert_eq!(complete.directories.folder_count(), 2);
    }

    #[test]
    fn compact_tree_keeps_every_folder_and_sorted_children() {
        let mut tree = DirectoryTree::new();
        for index in (0..60_000).rev() {
            tree.push_child(0, &format!("folder-{index:05}"));
        }
        let last_sibling = tree.records.len() - 1;
        let mut deepest = last_sibling;
        for _ in 0..100 {
            deepest = tree.push_child(deepest, "数据");
        }
        tree.records[deepest].directly_in_folder = 5;
        tree.records[last_sibling].directly_in_folder = 3;
        tree.finish(&WorkControl::default());

        let root = tree.directory(0);
        assert_eq!(tree.folder_count(), 60_101);
        assert_eq!(root.children.len(), 60_000);
        assert_eq!(root.children[0], last_sibling);
        assert_eq!(tree.directory(root.children[1]).name, "folder-00001");
        assert_eq!(
            tree.directory(*root.children.last().unwrap()).name,
            "folder-59999"
        );
        assert_eq!(root.logical_bytes, 8);
        assert_eq!(tree.directory(last_sibling).logical_bytes, 8);
        assert_eq!(tree.directory(deepest).name, "数据");
        assert_eq!(tree.directory(deepest).parent, Some(deepest - 1));
    }

    #[test]
    fn file_index_pages_each_subtree_in_size_order() {
        let fixture = Fixture::new();
        let folder = fixture.0.join("数据");
        let nested = folder.join("nested");
        let sibling = fixture.0.join("sibling");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&sibling).unwrap();
        fs::create_dir(folder.join("empty")).unwrap();
        fs::write(fixture.0.join("root-file"), [0; 200]).unwrap();
        fs::write(sibling.join("sibling-file"), [0; 175]).unwrap();
        for size in 0..155 {
            let parent = if size % 2 == 0 { &folder } else { &nested };
            fs::write(parent.join(format!("file-{size}")), vec![0; size]).unwrap();
        }
        let scan = scan(fixture.0.clone(), &WorkControl::default(), |_| {}).unwrap();
        let root = scan.directories.directory(0);
        assert_eq!(root.file_count, 157);
        assert!(
            scan.files
                .page(None, 0, 157)
                .map(|file| file.logical_bytes)
                .eq([200, 175].into_iter().chain((0..155).rev()))
        );
        let folder_index = root.children[0];
        let folder = scan.directories.directory(folder_index);
        assert_eq!(folder.name, "数据");
        assert_eq!(folder.file_count, 155);
        let selected = scan.files.select_folder(&scan.directories, folder_index);
        let page = |offset| scan.files.page(selected.as_ref(), offset, 25);
        assert!(
            (0..folder.file_count)
                .step_by(25)
                .flat_map(page)
                .map(|file| file.logical_bytes)
                .eq((0..155).rev())
        );
        let penultimate = page(153).next().unwrap();
        assert_eq!(penultimate.name, "file-1");
        assert_eq!(
            scan.directories.directory(penultimate.folder).name,
            "nested"
        );
        assert_eq!(page(154).next().unwrap().logical_bytes, 0);
        assert_eq!(page(155).count(), 0);

        let nested = scan
            .files
            .select_folder(&scan.directories, folder.children[0]);
        assert!(
            scan.files
                .page(nested.as_ref(), 0, 100)
                .map(|file| file.logical_bytes)
                .eq((1_u16..155).step_by(2).rev().map(u64::from))
        );
        let empty = scan
            .files
            .select_folder(&scan.directories, folder.children[1]);
        assert_eq!(scan.files.page(empty.as_ref(), 0, 25).count(), 0);
    }
}
