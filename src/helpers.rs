use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ffi::OsStr,
    fs, io,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Sender},
    },
    thread,
    time::{Duration, Instant},
};

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table, Wrap},
};

use crate::data_structures::{
    Advisory, App, CleanEvent, Coverage, Dependency, Ecosystem, Finding, Focus, Language, Mode, Panel, Platform,
    ProjectStatus, Relic, Root, RootKind, ScanEvent, ScanReport, Severity, SpecKind, Store, Tone, TreeNode, VulnEvent,
    VulnReport, VulnStatus,
};

// ======================================================================== platform

pub fn home_dir() -> Option<PathBuf> {
    let vars = if cfg!(windows) { ["USERPROFILE", "HOME"] } else { ["HOME", "USERPROFILE"] };
    vars.iter().filter_map(std::env::var_os).map(PathBuf::from).find(|p| p.is_dir())
}

/// `%LOCALAPPDATA%\devclean\devclean.db` on Windows, `$XDG_DATA_HOME/devclean/devclean.db`
/// (or `~/.local/share/...`) elsewhere. Tests never touch the real database.
pub fn database_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home_dir().map(|h| h.join(".local").join("share")))
    };
    base.map(|b| b.join("devclean").join("devclean.db"))
}

/// Home first, then every drive / filesystem / mount the platform exposes.
pub fn discover_roots(platform: &Platform) -> Vec<Root> {
    let mut roots = Vec::new();
    if let Some(home) = home_dir() {
        roots.push(Root { path: home, label: "Home".into(), kind: RootKind::Home, fs_type: None, volume: None });
    }
    roots.extend(platform_roots(platform));
    roots
}

#[cfg(windows)]
fn platform_roots(_platform: &Platform) -> Vec<Root> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    // SAFETY: no arguments, returns a bitmask.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| {
            let letter = (b'A' + i) as char;
            let path = format!("{letter}:\\");
            let wide = wide(Path::new(&path));
            // SAFETY: `wide` is a NUL-terminated UTF-16 string.
            let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
            let kind = match drive_type {
                2 | 5 => RootKind::Removable,
                4 => RootKind::Network,
                _ => RootKind::Drive,
            };
            // Only query local media: network shares and empty optical drives can stall.
            let (volume, fs_type) = if matches!(drive_type, 2 | 3 | 6) { volume_info(&wide) } else { (None, None) };
            Root { path: PathBuf::from(&path), label: format!("{letter}:"), kind, fs_type, volume }
        })
        .collect()
}

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn volume_info(root: &[u16]) -> (Option<String>, Option<String>) {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    let mut name = [0u16; 261];
    let mut fs = [0u16; 261];
    // SAFETY: buffers are sized as declared; optional out-params are null.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            name.as_mut_ptr(),
            name.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    };
    if ok == 0 {
        return (None, None);
    }
    let text = |buf: &[u16]| {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end])).filter(|s| !s.is_empty())
    };
    (text(&name), text(&fs))
}

#[cfg(not(windows))]
fn platform_roots(platform: &Platform) -> Vec<Root> {
    const IGNORED_PREFIXES: [&str; 3] = ["/mnt/wsl", "/mnt/wslg", "/usr/lib/wsl"];
    const MOUNT_PARENTS: [&str; 3] = ["/mnt/", "/media/", "/run/media/"];

    let mounts: Vec<(String, String, String, String)> = fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().map(unescape_mount);
            Some((fields.next()?, fields.next()?, fields.next()?, fields.next()?))
        })
        .collect();

    let root_fs = mounts.iter().rev().find(|(_, mp, _, _)| mp == "/").map(|(_, _, fs, _)| fs.clone());
    let mut roots = vec![Root {
        path: PathBuf::from("/"),
        label: "/".into(),
        kind: RootKind::Filesystem,
        fs_type: root_fs,
        volume: None,
    }];

    let mut seen = std::collections::HashSet::new();
    let mut extra: Vec<Root> = mounts
        .into_iter()
        .filter(|(_, mp, _, _)| MOUNT_PARENTS.iter().any(|p| mp.starts_with(p)))
        .filter(|(_, mp, _, _)| !IGNORED_PREFIXES.iter().any(|p| mp.starts_with(p)))
        .filter(|(_, mp, _, _)| seen.insert(mp.clone()))
        .map(|(device, mount_point, fs_type, options)| {
            let windows_drive = matches!(fs_type.as_str(), "9p" | "drvfs" | "virtiofs");
            let kind = match fs_type.as_str() {
                _ if windows_drive && matches!(platform, Platform::Wsl { .. }) => RootKind::Drive,
                "cifs" | "smb3" | "nfs" | "nfs4" | "sshfs" | "fuse.sshfs" => RootKind::Network,
                _ if mount_point.starts_with("/media/") || mount_point.starts_with("/run/media/") => {
                    RootKind::Removable
                }
                _ => RootKind::Mount,
            };
            // WSL drive mounts carry the Windows path either as device or as `path=C:\` option.
            let volume = options
                .split([',', ';'])
                .find_map(|o| o.strip_prefix("path="))
                .map(str::to_owned)
                .or_else(|| windows_drive.then(|| device.clone()))
                .filter(|v| v.contains(':'));
            Root { label: mount_point.clone(), path: PathBuf::from(mount_point), kind, fs_type: Some(fs_type), volume }
        })
        .collect();
    extra.sort_by(|a, b| a.path.cmp(&b.path));
    roots.extend(extra);
    roots
}

/// `/proc/mounts` escapes whitespace and backslashes as octal (`\040`).
#[cfg(not(windows))]
fn unescape_mount(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(code) = u8::from_str_radix(&field[i + 1..i + 4], 8)
        {
            out.push(code);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(total, free)` bytes of the volume holding `path`.
#[cfg(windows)]
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide = wide(path);
    let (mut available, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: `wide` is NUL-terminated and the out-params point to valid u64s.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
    (ok != 0 && total > 0).then_some((total, available))
}

/// `(total, free)` bytes of the volume holding `path`.
#[cfg(unix)]
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs is plain old data and is fully written on success.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stats) } != 0 {
        return None;
    }
    let block = stats.f_frsize as u64;
    let total = stats.f_blocks as u64 * block;
    (total > 0).then_some((total, stats.f_bavail as u64 * block))
}

#[cfg(not(any(windows, unix)))]
pub fn disk_space(_path: &Path) -> Option<(u64, u64)> {
    None
}

// ======================================================================== paths

pub fn names_equal(a: &OsStr, b: &OsStr) -> bool {
    if cfg!(windows) { a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase() } else { a == b }
}

/// Component-wise prefix test, case-insensitive on Windows.
pub fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    let mut components = path.components();
    prefix
        .components()
        .all(|want| components.next().is_some_and(|have| names_equal(have.as_os_str(), want.as_os_str())))
}

pub fn is_hidden(name: &str) -> bool {
    name.starts_with('.') || name.starts_with('$') || name == "System Volume Information"
}

/// Turn user input into an absolute, normalised path. Handles `~`, quotes and,
/// on WSL/Linux, Windows-style `C:\...` paths (mapped to `/mnt/c/...`).
pub fn resolve_input_path(input: &str) -> PathBuf {
    let trimmed = input.trim().trim_matches('"');
    let path = if let Some(rest) = trimmed.strip_prefix('~')
        && let Some(home) = home_dir()
    {
        home.join(rest.trim_start_matches(['/', '\\']))
    } else if cfg!(not(windows))
        && let [drive, b':', rest @ ..] = trimmed.as_bytes()
        && drive.is_ascii_alphabetic()
    {
        let rest = String::from_utf8_lossy(rest).replace('\\', "/");
        PathBuf::from(format!("/mnt/{}/{}", drive.to_ascii_lowercase() as char, rest.trim_start_matches('/')))
    } else {
        PathBuf::from(trimmed)
    };
    let absolute = std::path::absolute(&path).unwrap_or(path);
    let mut normalised = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalised.pop();
            }
            other => normalised.push(other),
        }
    }
    normalised
}

/// Shell-style Tab completion of the last path segment against existing directories.
pub fn complete_path(input: &str) -> Option<String> {
    let split = input.rfind(['/', '\\'])? + 1;
    let (dir_part, prefix) = input.split_at(split);
    let listing = list_dir(&resolve_input_path(dir_part)).ok()?;
    let prefix_lower = prefix.to_lowercase();
    let mut matches: Vec<String> =
        listing.dirs.into_iter().map(|(name, _)| name).filter(|n| n.to_lowercase().starts_with(&prefix_lower)).collect();
    matches.sort();
    let first = matches.first()?;
    let common = matches.iter().skip(1).fold(first.len(), |len, other| {
        first
            .char_indices()
            .zip(other.chars())
            .take_while(|((_, a), b)| a.to_lowercase().eq(b.to_lowercase()))
            .map(|((i, a), _)| i + a.len_utf8())
            .last()
            .unwrap_or(0)
            .min(len)
    });
    let mut completed = format!("{dir_part}{}", &first[..common]);
    if matches.len() == 1 {
        completed.push(std::path::MAIN_SEPARATOR);
    }
    Some(completed)
}

// ======================================================================== detection

/// Directory entries split into real subdirectories (symlinks/junctions excluded) and file names.
struct DirListing {
    dirs: Vec<(String, PathBuf)>,
    files: Vec<String>,
}

fn list_dir(path: &Path) -> io::Result<DirListing> {
    let mut listing = DirListing { dirs: Vec::new(), files: Vec::new() };
    for entry in fs::read_dir(path)?.flatten() {
        let Ok(file_type) = entry.file_type() else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if file_type.is_dir() {
            listing.dirs.push((name, entry.path()));
        } else if file_type.is_file() {
            listing.files.push(name);
        }
    }
    Ok(listing)
}

const PYTHON_MANIFESTS: [&str; 8] =
    ["pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "poetry.lock", "uv.lock", "tox.ini", "environment.yml"];
const DOTNET_MANIFESTS: [&str; 3] = [".csproj", ".fsproj", ".vbproj"];
const PYTHON_CACHES: [&str; 5] = ["__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox"];
const NODE_CACHES: [&str; 6] = [".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache", ".angular"];
const RUST_TARGET_MARKERS: [&str; 4] = ["CACHEDIR.TAG", ".rustc_info.json", "debug", "release"];

/// Languages whose project manifest sits directly in a directory with these files.
fn project_languages(files: &[String]) -> Vec<Language> {
    let lower: Vec<String> = files.iter().map(|f| f.to_lowercase()).collect();
    let mut languages = Vec::new();
    if files.iter().any(|f| f == "Cargo.toml") {
        languages.push(Language::Rust);
    }
    if lower.iter().any(|f| DOTNET_MANIFESTS.iter().any(|ext| f.ends_with(ext))) {
        languages.push(Language::DotNet);
    }
    let requirements = lower.iter().any(|f| f.starts_with("requirements") && f.ends_with(".txt"));
    if requirements || files.iter().any(|f| PYTHON_MANIFESTS.contains(&f.as_str())) {
        languages.push(Language::Python);
    }
    if files.iter().any(|f| f == "package.json") {
        languages.push(Language::Node);
    }
    languages
}

fn has_python_sources(files: &[String]) -> bool {
    files.iter().any(|f| f.ends_with(".py"))
}

/// Decide whether `path` (named `name`, inside a directory with `parent_languages`)
/// is build output. Every rule requires a matching project next to the relic.
fn classify_relic(
    parent_languages: &[Language],
    parent_has_python: bool,
    python_scope: bool,
    name: &str,
    path: &Path,
) -> Option<(Language, &'static str)> {
    if parent_languages.contains(&Language::Rust)
        && name == "target"
        && RUST_TARGET_MARKERS.iter().any(|m| path.join(m).exists())
    {
        return Some((Language::Rust, "target"));
    }
    if parent_languages.contains(&Language::DotNet) {
        if name.eq_ignore_ascii_case("bin") {
            return Some((Language::DotNet, "bin"));
        }
        if name.eq_ignore_ascii_case("obj") {
            return Some((Language::DotNet, "obj"));
        }
    }
    let pythonish = parent_has_python || parent_languages.contains(&Language::Python);
    if pythonish && path.join("pyvenv.cfg").is_file() {
        return Some((Language::Python, "venv"));
    }
    if (pythonish || python_scope) && PYTHON_CACHES.contains(&name) {
        return Some((Language::Python, "cache"));
    }
    if parent_languages.contains(&Language::Node) {
        if name == "node_modules" {
            return Some((Language::Node, "node_modules"));
        }
        if NODE_CACHES.contains(&name) {
            return Some((Language::Node, "cache"));
        }
    }
    None
}

pub fn root_node(root: Root) -> TreeNode {
    let languages = list_dir(&root.path).map(|l| project_languages(&l.files)).unwrap_or_default();
    TreeNode {
        path: root.path.clone(),
        name: root.label.clone(),
        depth: 0,
        expanded: false,
        leaf: false,
        hidden: false,
        python_scope: languages.contains(&Language::Python),
        languages,
        relic: None,
        root: Some(root),
    }
}

pub fn load_children(parent: &TreeNode, show_hidden: bool) -> Vec<TreeNode> {
    let Ok(listing) = list_dir(&parent.path) else { return Vec::new() };
    let languages = project_languages(&listing.files);
    let has_python = has_python_sources(&listing.files);
    let mut dirs = listing.dirs;
    dirs.sort_by_cached_key(|(name, _)| name.to_lowercase());
    dirs.into_iter()
        .filter_map(|(name, path)| {
            let hidden = is_hidden(&name);
            if hidden && !show_hidden {
                return None;
            }
            let relic = classify_relic(&languages, has_python, parent.python_scope, &name, &path).map(|(l, _)| l);
            let (child_languages, leaf) = match list_dir(&path) {
                Ok(child) => (project_languages(&child.files), child.dirs.is_empty()),
                Err(_) => (Vec::new(), true),
            };
            Some(TreeNode {
                depth: parent.depth + 1,
                expanded: false,
                leaf,
                hidden,
                root: None,
                python_scope: parent.python_scope || child_languages.contains(&Language::Python),
                languages: child_languages,
                relic,
                name,
                path,
            })
        })
        .collect()
}

// ======================================================================== scanning

const SKIP_ALWAYS: [&str; 16] = [
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".cargo",
    ".rustup",
    ".nuget",
    ".npm",
    ".pnpm-store",
    ".gradle",
    ".m2",
    "AppData",
    "site-packages",
    "$RECYCLE.BIN",
    "System Volume Information",
    ".Trash",
];
const SKIP_AT_VOLUME_ROOT: [&str; 20] = [
    "Windows",
    "Program Files",
    "Program Files (x86)",
    "ProgramData",
    "proc",
    "sys",
    "dev",
    "run",
    "snap",
    "boot",
    "usr",
    "lib",
    "lib32",
    "lib64",
    "libx32",
    "bin",
    "sbin",
    "etc",
    "var",
    "lost+found",
];

pub fn spawn_scan(root: PathBuf, volume_roots: Vec<PathBuf>, cancel: Arc<AtomicBool>, tx: Sender<ScanEvent>) {
    thread::spawn(move || {
        let (dirs, cancelled) = scan(&root, &volume_roots, &cancel, &tx);
        let _ = tx.send(ScanEvent::Finished { dirs, cancelled });
    });
}

/// Depth-first walk that never descends into relics, VCS metadata or package caches.
/// Relics are reported as soon as they are found; a second thread measures their size,
/// so one huge `target/` does not hold up discovery of everything after it.
fn scan(root: &Path, volume_roots: &[PathBuf], cancel: &AtomicBool, tx: &Sender<ScanEvent>) -> (u64, bool) {
    let (measure_tx, measure_rx) = mpsc::channel::<PathBuf>();
    let (dirs, cancelled) = thread::scope(|scope| {
        scope.spawn(move || {
            for path in measure_rx {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let _ = tx.send(ScanEvent::Progress { dirs: 0, current: path.clone() });
                let (bytes, files) = measure(&path, cancel);
                let _ = tx.send(ScanEvent::Measured { path, bytes, files });
            }
        });
        // `measure_tx` moves into `walk` and is dropped when it returns, which ends the measurer.
        let (dirs, cancelled) = walk(root, volume_roots, cancel, tx, measure_tx);
        (dirs, cancelled)
    });
    // A cancel that arrives while only measuring is left still counts as cancelled.
    (dirs, cancelled || cancel.load(Ordering::Relaxed))
}

fn walk(
    root: &Path,
    volume_roots: &[PathBuf],
    cancel: &AtomicBool,
    tx: &Sender<ScanEvent>,
    measure_tx: Sender<PathBuf>,
) -> (u64, bool) {
    let emit_relic = |path: &Path, project: &Path, language: Language, kind: &'static str| {
        let relic = Relic {
            path: path.to_path_buf(),
            project: project.to_path_buf(),
            language,
            kind,
            bytes: 0,
            files: 0,
            measured: false,
            selected: true,
            error: None,
        };
        let _ = tx.send(ScanEvent::Relic(relic));
        let _ = measure_tx.send(path.to_path_buf());
    };

    // The selected folder may itself be a relic (e.g. the user picked a `target/`).
    if let Some(parent) = root.parent()
        && let Some(name) = root.file_name().map(|n| n.to_string_lossy())
        && let Ok(listing) = list_dir(parent)
    {
        let languages = project_languages(&listing.files);
        let has_python = has_python_sources(&listing.files);
        let scope = languages.contains(&Language::Python);
        if let Some((language, kind)) = classify_relic(&languages, has_python, scope, &name, root) {
            emit_relic(root, parent, language, kind);
            return (1, cancel.load(Ordering::Relaxed));
        }
    }

    // (directory, inside a Python project, nearest ancestor project)
    let mut stack: Vec<(PathBuf, bool, Option<PathBuf>)> = vec![(root.to_path_buf(), false, None)];
    let mut dirs = 0u64;
    let mut last_progress = Instant::now();
    while let Some((dir, inherited_scope, inherited_owner)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return (dirs, true);
        }
        dirs += 1;
        if last_progress.elapsed() >= Duration::from_millis(50) {
            let _ = tx.send(ScanEvent::Progress { dirs, current: dir.clone() });
            last_progress = Instant::now();
        }
        let Ok(listing) = list_dir(&dir) else { continue };
        // A virtualenv that does not belong to a project: leave it alone, don't descend.
        if listing.files.iter().any(|f| f == "pyvenv.cfg") {
            continue;
        }
        let languages = project_languages(&listing.files);
        let has_python = has_python_sources(&listing.files);
        let scope = inherited_scope || languages.contains(&Language::Python);
        let owner = if languages.is_empty() {
            inherited_owner
        } else {
            let _ = tx.send(ScanEvent::Project { path: dir.clone(), languages: languages.clone() });
            Some(dir.clone())
        };
        let at_volume_root = dir.parent().is_none() || volume_roots.iter().any(|r| r == &dir);
        for (name, path) in listing.dirs {
            if let Some((language, kind)) = classify_relic(&languages, has_python, scope, &name, &path) {
                emit_relic(&path, owner.as_deref().unwrap_or(&dir), language, kind);
            } else if !(SKIP_ALWAYS.contains(&name.as_str())
                || at_volume_root && SKIP_AT_VOLUME_ROOT.contains(&name.as_str()))
            {
                stack.push((path, scope, owner.clone()));
            }
        }
    }
    (dirs, false)
}

/// `(bytes, files)` below `path`, without following links.
fn measure(path: &Path, cancel: &AtomicBool) -> (u64, u64) {
    let (mut bytes, mut files) = (0, 0);
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(_) => {
                    bytes += entry.metadata().map_or(0, |m| m.len());
                    files += 1;
                }
                Err(_) => {}
            }
        }
    }
    (bytes, files)
}

// ======================================================================== cleaning

pub fn spawn_clean(targets: Vec<(PathBuf, u64)>, cancel: Arc<AtomicBool>, tx: Sender<CleanEvent>) {
    thread::spawn(move || {
        for (path, bytes) in targets {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let _ = tx.send(CleanEvent::Working(path.clone()));
            let mut pending = 0;
            let mut last_report = Instant::now();
            let result = remove_relic(&path, &cancel, &mut |freed| {
                pending += freed;
                if last_report.elapsed() >= Duration::from_millis(50) {
                    let _ = tx.send(CleanEvent::Freed(std::mem::take(&mut pending)));
                    last_report = Instant::now();
                }
            });
            if pending > 0 {
                let _ = tx.send(CleanEvent::Freed(pending));
            }
            let event = match result {
                Ok(()) => CleanEvent::Removed { path, bytes },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    CleanEvent::Failed { path, bytes, error: "stopped partway".into() }
                }
                Err(e) => CleanEvent::Failed { path, bytes, error: e.to_string() },
            };
            let _ = tx.send(event);
        }
        let _ = tx.send(CleanEvent::Finished { cancelled: cancel.load(Ordering::Relaxed) });
    });
}

/// Delete `path` file by file, reporting freed bytes through `on_freed` and stopping
/// between files when `cancel` is set. Links (symlinks, junctions) are removed, never followed.
fn remove_relic(path: &Path, cancel: &AtomicBool, on_freed: &mut impl FnMut(u64)) -> io::Result<()> {
    // Re-check right before deleting: must still be a real directory, never a link.
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(io::Error::other("no longer a directory, skipped"));
    }
    let mut first_error = None;
    // (directory, children already deleted)
    let mut stack = vec![(path.to_path_buf(), false)];
    while let Some((dir, emptied)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if emptied {
            if let Err(e) = remove_empty_dir(&dir) {
                first_error.get_or_insert(e);
            }
            continue;
        }
        stack.push((dir.clone(), true));
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                first_error.get_or_insert(e);
                continue;
            }
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else { continue };
            let child = entry.path();
            if file_type.is_dir() && !file_type.is_symlink() {
                stack.push((child, false));
                continue;
            }
            let bytes = if file_type.is_file() { entry.metadata().map_or(0, |m| m.len()) } else { 0 };
            match remove_entry(&child, file_type.is_symlink()) {
                Ok(()) => on_freed(bytes),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Remove a file or a link. A directory link (junction) needs `remove_dir`, which
/// deletes the link itself and leaves its target alone.
fn remove_entry(path: &Path, is_link: bool) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(_) if is_link => fs::remove_dir(path),
        // Windows refuses to delete read-only files; build tools occasionally produce them.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let mut permissions = fs::symlink_metadata(path)?.permissions();
            if !permissions.readonly() {
                return Err(e);
            }
            // On Windows this clears FILE_ATTRIBUTE_READONLY; on Unix the error is not about the file's mode.
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            fs::set_permissions(path, permissions)?;
            fs::remove_file(path)
        }
        result => result,
    }
}

/// On Windows a just-deleted file can linger while a scanner (e.g. Defender) holds it,
/// so its directory briefly reports "not empty". Retry a few times before giving up.
fn remove_empty_dir(path: &Path) -> io::Result<()> {
    let mut attempt = 0;
    loop {
        match fs::remove_dir(path) {
            Err(_) if attempt < 5 => {
                attempt += 1;
                thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

// ======================================================================== dependencies

/// One ecosystem's dependencies: `(deps, read from a lockfile, files used)`.
type Part = (Vec<Dependency>, bool, Vec<String>);

/// Everything known about a project's dependencies.
struct Collected {
    deps: Vec<Dependency>,
    coverage: Coverage,
    sources: Vec<String>,
}

fn collect_dependencies(project: &Path, languages: &[Language]) -> Collected {
    let mut collected = Collected { deps: Vec::new(), coverage: Coverage::Exact, sources: Vec::new() };
    let mut read_any = false;
    for &language in languages {
        let part = match language {
            Language::Rust => rust_dependencies(project),
            Language::Node => node_dependencies(project),
            Language::Python => python_dependencies(project),
            Language::DotNet => dotnet_dependencies(project),
        };
        match part {
            Some((deps, exact, sources)) => {
                read_any = true;
                if !exact {
                    collected.coverage = Coverage::Partial;
                }
                collected.deps.extend(deps);
                collected.sources.extend(sources);
            }
            None => collected.coverage = Coverage::Partial,
        }
    }
    if !read_any {
        collected.coverage = Coverage::None;
    }
    collected
}

/// How `file` is shown in reports: relative to the project when inside it.
fn source_label(project: &Path, file: &Path) -> String {
    file.strip_prefix(project).unwrap_or(file).display().to_string()
}

/// The lockfile in `project`, or in a workspace root up to four levels above it.
fn workspace_lockfile(project: &Path, names: &[&str], is_workspace_root: fn(&Path) -> bool) -> Option<PathBuf> {
    project
        .ancestors()
        .take(5)
        .filter(|dir| *dir == project || is_workspace_root(dir))
        .find_map(|dir| names.iter().map(|n| dir.join(n)).find(|p| p.is_file()))
}

fn read_toml(path: &Path) -> Option<toml::Table> {
    toml::from_str(&fs::read_to_string(path).ok()?).ok()
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

fn dependency(
    ecosystem: Ecosystem,
    name: &str,
    requirement: Option<&str>,
    local: bool,
    direct: bool,
    source: &str,
) -> Dependency {
    let requirement = requirement.unwrap_or("").trim();
    let (spec, version) =
        if local { (SpecKind::Unchecked, String::new()) } else { classify_requirement(ecosystem, requirement) };
    let name = if ecosystem == Ecosystem::PyPI { normalize_pypi(name) } else { name.to_string() };
    Dependency { ecosystem, name, version, spec, direct, requirement: requirement.to_string(), source: source.to_string() }
}

fn exact(ecosystem: Ecosystem, name: &str, version: &str, direct: bool, source: &str) -> Dependency {
    let name = if ecosystem == Ecosystem::PyPI { normalize_pypi(name) } else { name.to_string() };
    Dependency {
        ecosystem,
        name,
        version: version.to_string(),
        spec: SpecKind::Exact,
        direct,
        requirement: version.to_string(),
        source: source.to_string(),
    }
}

fn unchecked(ecosystem: Ecosystem, name: &str, requirement: &str, direct: bool, source: &str) -> Dependency {
    dependency(ecosystem, name, Some(requirement), true, direct, source)
}

/// Collapse repeated `(ecosystem, name, version, spec)` entries, keeping `direct` if any copy is direct.
fn dedupe(deps: Vec<Dependency>) -> Vec<Dependency> {
    let mut index: HashMap<(Ecosystem, String, String, SpecKind), usize> = HashMap::new();
    let mut out: Vec<Dependency> = Vec::new();
    for dep in deps {
        let key = (dep.ecosystem, dep.name.clone(), dep.version.clone(), dep.spec);
        match index.get(&key) {
            Some(&i) => out[i].direct |= dep.direct,
            None => {
                index.insert(key, out.len());
                out.push(dep);
            }
        }
    }
    out
}

/// PEP 503 normalisation: lowercase, runs of `-_.` become one `-`.
pub fn normalize_pypi(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// `1` → `1.0.0`, `1.2` → `1.2.0`; anything longer is left alone.
fn pad_semver(version: &str) -> String {
    let (core, rest) = version.split_at(version.find(['-', '+']).unwrap_or(version.len()));
    let mut parts: Vec<&str> = core.split('.').collect();
    while parts.len() < 3 {
        parts.push("0");
    }
    format!("{}{rest}", parts.join("."))
}

/// The leading numeric part of a version with wildcards: `1.2.*` → `1.2`, `1.x` → `1`.
fn wildcard_floor(version: &str) -> Option<String> {
    let parts: Vec<&str> = version.split('.').take_while(|p| !matches!(*p, "*" | "x" | "X")).collect();
    let first = parts.first()?;
    first.chars().next().filter(char::is_ascii_digit)?;
    Some(parts.join("."))
}

fn starts_with_digit(text: &str) -> bool {
    text.chars().next().is_some_and(|c| c.is_ascii_digit())
}

/// Turn a manifest requirement into the version to check.
/// Exact pins stay exact; ranges are checked at the lowest version they allow.
pub fn classify_requirement(ecosystem: Ecosystem, requirement: &str) -> (SpecKind, String) {
    let unchecked = (SpecKind::Unchecked, String::new());
    let req = requirement.trim();
    if req.is_empty() || req == "*" {
        return unchecked;
    }
    match ecosystem {
        Ecosystem::CratesIo => {
            let mut floor = None;
            for comparator in req.split(',').map(str::trim) {
                if let Some(v) = comparator.strip_prefix('=').filter(|_| !comparator.starts_with("=="))
                    && starts_with_digit(v.trim())
                {
                    return (SpecKind::Exact, pad_semver(v.trim()));
                }
                let v = comparator.trim_start_matches(">=").trim_start_matches(['^', '~']).trim();
                if comparator.starts_with(['<', '>']) && !comparator.starts_with(">=") {
                    continue;
                }
                if let Some(base) = wildcard_floor(v) {
                    floor.get_or_insert(pad_semver(&base));
                }
            }
            floor.map_or(unchecked, |v| (SpecKind::RangeFloor, v))
        }
        Ecosystem::Npm => {
            const NOT_A_VERSION: [&str; 11] =
                ["file:", "link:", "git", "http", "workspace:", "github:", "portal:", "patch:", "npm:", "latest", "next"];
            let first = req.split("||").next().unwrap_or("").trim();
            if NOT_A_VERSION.iter().any(|p| first.starts_with(p)) || first.contains('/') || first.is_empty() {
                return unchecked;
            }
            // Hyphen ranges (`1.2.3 - 2`) and comparator sets (`>=1.2 <2`) both start with the floor.
            let comparator = first.split_whitespace().next().unwrap_or("");
            let bare = comparator.trim_start_matches('=').trim_start_matches('v');
            if bare.split('.').count() == 3 && bare.split(['-', '+']).next().is_some_and(|core| {
                core.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            }) {
                return (SpecKind::Exact, bare.to_string());
            }
            if comparator.starts_with('<') || (comparator.starts_with('>') && !comparator.starts_with(">=")) {
                return unchecked;
            }
            let v = comparator.trim_start_matches(">=").trim_start_matches(['^', '~', '=', 'v']);
            wildcard_floor(v).map_or(unchecked, |base| (SpecKind::RangeFloor, pad_semver(&base)))
        }
        Ecosystem::PyPI => {
            let mut floor = None;
            for clause in req.split(',').map(str::trim) {
                if let Some(v) = clause.strip_prefix("===").or_else(|| clause.strip_prefix("==")) {
                    let v = v.trim();
                    if let Some(base) = v.strip_suffix(".*") {
                        floor.get_or_insert(base.to_string());
                    } else if starts_with_digit(v) {
                        return (SpecKind::Exact, v.to_string());
                    }
                } else if let Some(v) = clause.strip_prefix("~=").or_else(|| clause.strip_prefix(">=")) {
                    floor.get_or_insert(v.trim().to_string());
                } else if let Some(v) = clause.strip_prefix(['^', '~']) {
                    // Poetry caret / tilde.
                    floor.get_or_insert(v.trim().to_string());
                } else if starts_with_digit(clause) {
                    // Poetry: a bare version means exactly that version.
                    match wildcard_floor(clause) {
                        Some(base) if base != clause => {
                            floor.get_or_insert(base);
                        }
                        _ => return (SpecKind::Exact, clause.to_string()),
                    }
                }
            }
            floor.filter(|v| starts_with_digit(v)).map_or(unchecked, |v| (SpecKind::RangeFloor, v))
        }
        Ecosystem::NuGet => {
            if req.contains("$(") {
                return unchecked;
            }
            if let Some(inner) = req.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
                && !inner.contains(',')
            {
                return (SpecKind::Exact, inner.trim().to_string());
            }
            if let Some(inner) = req.strip_prefix('[') {
                let low = inner.split(',').next().unwrap_or("").trim();
                return if starts_with_digit(low) { (SpecKind::RangeFloor, low.to_string()) } else { unchecked };
            }
            if req.starts_with('(') {
                return unchecked;
            }
            if req.contains('*') {
                return wildcard_floor(req).map_or(unchecked, |base| (SpecKind::RangeFloor, base));
            }
            // A bare NuGet version is a minimum, and restore picks the lowest match: that version.
            if starts_with_digit(req) { (SpecKind::Exact, req.to_string()) } else { unchecked }
        }
    }
}

// ---------------------------------------------------------------- Rust

fn cargo_workspace_root(dir: &Path) -> bool {
    fs::read_to_string(dir.join("Cargo.toml")).is_ok_and(|t| t.contains("[workspace"))
}

fn rust_dependencies(project: &Path) -> Option<Part> {
    let manifest = read_toml(&project.join("Cargo.toml"));
    let declared = manifest.as_ref().map(|m| cargo_manifest_deps(m, "Cargo.toml")).unwrap_or_default();
    let direct: HashSet<&str> = declared.iter().map(|d| d.name.as_str()).collect();
    if let Some(lock) = workspace_lockfile(project, &["Cargo.lock"], cargo_workspace_root)
        && let Some(deps) = fs::read_to_string(&lock)
            .ok()
            .and_then(|text| parse_cargo_lock(&text, &direct, &source_label(project, &lock)))
    {
        return Some((deps, true, vec![source_label(project, &lock)]));
    }
    manifest.map(|_| (declared, false, vec!["Cargo.toml".to_string()]))
}

fn parse_cargo_lock(text: &str, direct: &HashSet<&str>, source: &str) -> Option<Vec<Dependency>> {
    let table: toml::Table = toml::from_str(text).ok()?;
    let packages = table.get("package").and_then(|p| p.as_array()).map(Vec::as_slice).unwrap_or_default();
    let deps = packages
        .iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?;
            let version = p.get("version")?.as_str()?;
            // No source: a crate of this workspace or a path dependency.
            let origin = p.get("source")?.as_str()?;
            let is_direct = direct.contains(name);
            Some(if origin.starts_with("registry+") || origin.starts_with("sparse+") {
                exact(Ecosystem::CratesIo, name, version, is_direct, source)
            } else {
                unchecked(Ecosystem::CratesIo, name, origin, is_direct, source)
            })
        })
        .collect();
    Some(dedupe(deps))
}

fn cargo_manifest_deps(manifest: &toml::Table, source: &str) -> Vec<Dependency> {
    const KEYS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables: Vec<&toml::Table> = KEYS.iter().filter_map(|k| manifest.get(*k)?.as_table()).collect();
    if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
        for target in targets.values().filter_map(|t| t.as_table()) {
            tables.extend(KEYS.iter().filter_map(|k| target.get(*k)?.as_table()));
        }
    }
    if let Some(workspace) = manifest.get("workspace").and_then(|w| w.get("dependencies")).and_then(|d| d.as_table()) {
        tables.push(workspace);
    }
    let mut deps = Vec::new();
    for table in tables {
        for (key, value) in table {
            let (name, requirement, local) = match value {
                toml::Value::String(req) => (key.as_str(), Some(req.as_str()), false),
                toml::Value::Table(t) => (
                    t.get("package").and_then(|p| p.as_str()).unwrap_or(key),
                    t.get("version").and_then(|v| v.as_str()),
                    ["path", "git", "workspace"].iter().any(|k| t.contains_key(*k)),
                ),
                _ => continue,
            };
            let requirement = requirement.or(local.then_some("path / git / workspace"));
            deps.push(dependency(Ecosystem::CratesIo, name, requirement, local, true, source));
        }
    }
    dedupe(deps)
}

// ---------------------------------------------------------------- JS / TS

fn node_workspace_root(dir: &Path) -> bool {
    dir.join("pnpm-workspace.yaml").is_file()
        || dir.join("lerna.json").is_file()
        || fs::read_to_string(dir.join("package.json")).is_ok_and(|t| t.contains("\"workspaces\""))
}

fn node_dependencies(project: &Path) -> Option<Part> {
    const LOCKFILES: [&str; 4] = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];
    let manifest = read_json(&project.join("package.json"));
    let declared = manifest.as_ref().map(|m| package_json_deps(m, "package.json")).unwrap_or_default();
    let direct: HashSet<&str> = declared.iter().map(|d| d.name.as_str()).collect();
    if let Some(lock) = workspace_lockfile(project, &LOCKFILES, node_workspace_root)
        && let Ok(text) = fs::read_to_string(&lock)
    {
        let source = source_label(project, &lock);
        let file = lock.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let parsed = match file.as_str() {
            "pnpm-lock.yaml" => Some(parse_pnpm_lock(&text, &direct, &source)),
            "yarn.lock" => Some(parse_yarn_lock(&text, &direct, &source)),
            _ => parse_package_lock(&text, &direct, &source),
        };
        if let Some(deps) = parsed {
            return Some((deps, true, vec![source]));
        }
    }
    manifest.map(|_| (declared, false, vec!["package.json".to_string()]))
}

fn package_json_deps(manifest: &serde_json::Value, source: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for key in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(map) = manifest.get(key).and_then(|m| m.as_object()) else { continue };
        for (name, requirement) in map {
            let requirement = requirement.as_str().unwrap_or("");
            // `npm:real-name@^1.2` aliases another package.
            if let Some(alias) = requirement.strip_prefix("npm:")
                && let Some(at) = alias.get(1..).and_then(|a| a.find('@')).map(|i| i + 1)
            {
                deps.push(dependency(Ecosystem::Npm, &alias[..at], Some(&alias[at + 1..]), false, true, source));
            } else {
                deps.push(dependency(Ecosystem::Npm, name, Some(requirement), false, true, source));
            }
        }
    }
    dedupe(deps)
}

fn parse_package_lock(text: &str, direct: &HashSet<&str>, source: &str) -> Option<Vec<Dependency>> {
    let lock: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut deps = Vec::new();
    if let Some(packages) = lock.get("packages").and_then(|p| p.as_object()) {
        for (key, entry) in packages {
            let Some(at) = key.rfind("node_modules/") else { continue };
            if entry.get("link").and_then(|l| l.as_bool()) == Some(true) {
                continue;
            }
            let folder_name = &key[at + "node_modules/".len()..];
            let name = entry.get("name").and_then(|n| n.as_str()).unwrap_or(folder_name);
            let Some(version) = entry.get("version").and_then(|v| v.as_str()) else { continue };
            let is_direct = key == &format!("node_modules/{folder_name}") && direct.contains(name);
            let resolved = entry.get("resolved").and_then(|r| r.as_str()).unwrap_or("");
            if resolved.starts_with("git") || resolved.starts_with("file:") || !starts_with_digit(version) {
                deps.push(unchecked(Ecosystem::Npm, name, version, is_direct, source));
            } else {
                deps.push(exact(Ecosystem::Npm, name, version, is_direct, source));
            }
        }
    } else {
        // lockfileVersion 1: nested `dependencies` maps.
        let mut stack = vec![(lock.get("dependencies")?, true)];
        while let Some((map, top)) = stack.pop() {
            let Some(map) = map.as_object() else { continue };
            for (name, entry) in map {
                if let Some(version) = entry.get("version").and_then(|v| v.as_str()) {
                    let is_direct = top && direct.contains(name.as_str());
                    if starts_with_digit(version) {
                        deps.push(exact(Ecosystem::Npm, name, version, is_direct, source));
                    } else {
                        deps.push(unchecked(Ecosystem::Npm, name, version, is_direct, source));
                    }
                }
                if let Some(nested) = entry.get("dependencies") {
                    stack.push((nested, false));
                }
            }
        }
    }
    Some(dedupe(deps))
}

/// pnpm-lock.yaml, versions 5 to 9, read line by line from its `packages:` section.
fn parse_pnpm_lock(text: &str, direct: &HashSet<&str>, source: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") || !line.trim_end().ends_with(':') {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']).trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        let last_segment = key.rsplit('/').next().unwrap_or(key);
        let (name, version) = if starts_with_digit(last_segment) && key.contains('/') {
            // v5: `/name/1.2.3_peer@x` or `/@scope/name/1.2.3`
            let cut = key.len() - last_segment.len() - 1;
            (&key[..cut], last_segment.split('_').next().unwrap_or(last_segment))
        } else {
            let Some(at) = key.get(1..).and_then(|k| k.rfind('@')).map(|i| i + 1) else { continue };
            (&key[..at], &key[at + 1..])
        };
        if starts_with_digit(version) {
            deps.push(exact(Ecosystem::Npm, name, version, direct.contains(name), source));
        }
    }
    dedupe(deps)
}

/// yarn.lock, classic (v1) and berry: a header line per package, then an indented `version`.
fn parse_yarn_lock(text: &str, direct: &HashSet<&str>, source: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            let first = line.trim_end().trim_end_matches(':').split(", ").next().unwrap_or("").trim_matches('"');
            let local = ["@workspace:", "@link:", "@portal:", "@file:"].iter().any(|p| first.contains(p));
            current = first
                .get(1..)
                .and_then(|f| f.find('@'))
                .map(|i| first[..i + 1].to_string())
                .filter(|_| !local && first != "__metadata");
            continue;
        }
        let trimmed = line.trim_start();
        if let Some(name) = &current
            && let Some(rest) = trimmed.strip_prefix("version")
        {
            let version = rest.trim_start_matches(':').trim().trim_matches('"');
            if starts_with_digit(version) {
                deps.push(exact(Ecosystem::Npm, name, version, direct.contains(name.as_str()), source));
            }
            current = None;
        }
    }
    dedupe(deps)
}

// ---------------------------------------------------------------- Python

fn python_dependencies(project: &Path) -> Option<Part> {
    let pyproject = read_toml(&project.join("pyproject.toml"));
    let mut declared = pyproject.as_ref().map(pyproject_deps).unwrap_or_default();
    if let Some(pipfile) = read_toml(&project.join("Pipfile")) {
        declared.extend(pipfile_deps(&pipfile));
    }
    let direct: HashSet<String> = declared.iter().map(|d| d.name.clone()).collect();

    for lock in ["poetry.lock", "uv.lock"] {
        if let Some(table) = read_toml(&project.join(lock)) {
            return Some((python_toml_lock(&table, &direct, lock), true, vec![lock.to_string()]));
        }
    }
    if let Some(lock) = read_json(&project.join("Pipfile.lock")) {
        return Some((pipfile_lock(&lock, &direct), true, vec!["Pipfile.lock".to_string()]));
    }

    let mut requirement_files: Vec<String> = list_dir(project)
        .map(|l| l.files)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| {
            let lower = f.to_lowercase();
            lower.starts_with("requirements") && lower.ends_with(".txt")
        })
        .collect();
    requirement_files.sort();
    let mut requirements = Vec::new();
    for file in &requirement_files {
        if let Ok(text) = fs::read_to_string(project.join(file)) {
            requirements.extend(parse_requirements(&text, file));
        }
    }
    // A fully pinned requirements file (pip freeze, pip-compile) lists the whole environment.
    if !requirements.is_empty() && requirements.iter().all(|d| d.spec == SpecKind::Exact) {
        return Some((dedupe(requirements), true, requirement_files));
    }
    let mut sources = requirement_files;
    if pyproject.is_some() {
        sources.push("pyproject.toml".into());
    }
    if project.join("Pipfile").is_file() {
        sources.push("Pipfile".into());
    }
    requirements.extend(declared);
    (!sources.is_empty()).then(|| (dedupe(requirements), false, sources))
}

/// `name[extra] >=1.0, <2 ; markers` → `(name, requirement)`; `None` requirement for URL installs.
fn parse_pep508(text: &str) -> Option<(String, Option<String>)> {
    let text = text.split(';').next()?.trim();
    let end = text.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))).unwrap_or(text.len());
    let name = &text[..end];
    if name.is_empty() {
        return None;
    }
    let mut rest = text[end..].trim_start();
    if rest.starts_with('[') {
        rest = rest.find(']').map_or("", |i| rest[i + 1..].trim_start());
    }
    if rest.starts_with('@') {
        return Some((name.to_string(), None));
    }
    let rest = rest.trim_start_matches('(').trim_end_matches(')').trim();
    Some((name.to_string(), Some(rest.to_string())))
}

fn parse_requirements(text: &str, source: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for line in text.lines() {
        let line = line.split(" #").next().unwrap_or("").split("--hash").next().unwrap_or("");
        let line = line.trim().trim_end_matches('\\').trim();
        if line.is_empty() || line.starts_with(['#', '-', '.', '/']) || line.split_whitespace().next().is_some_and(|w| w.contains("//")) {
            continue;
        }
        if let Some((name, requirement)) = parse_pep508(line) {
            let local = requirement.is_none();
            let requirement = requirement.unwrap_or_else(|| "url".into());
            deps.push(dependency(Ecosystem::PyPI, &name, Some(&requirement), local, true, source));
        }
    }
    deps
}

fn pyproject_deps(pyproject: &toml::Table) -> Vec<Dependency> {
    const SOURCE: &str = "pyproject.toml";
    let mut deps = Vec::new();
    let mut add_pep508 = |items: Option<&toml::Value>| {
        for item in items.and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or_default() {
            if let Some((name, requirement)) = item.as_str().and_then(parse_pep508) {
                let local = requirement.is_none();
                deps.push(dependency(Ecosystem::PyPI, &name, requirement.as_deref(), local, true, SOURCE));
            }
        }
    };
    let project = pyproject.get("project");
    add_pep508(project.and_then(|p| p.get("dependencies")));
    for group in [project.and_then(|p| p.get("optional-dependencies")), pyproject.get("dependency-groups")] {
        for items in group.and_then(|g| g.as_table()).map(|t| t.values().collect::<Vec<_>>()).unwrap_or_default() {
            add_pep508(Some(items));
        }
    }
    let poetry = pyproject.get("tool").and_then(|t| t.get("poetry"));
    let mut tables: Vec<&toml::Table> = ["dependencies", "dev-dependencies"]
        .iter()
        .filter_map(|k| poetry.and_then(|p| p.get(*k)).and_then(|d| d.as_table()))
        .collect();
    if let Some(groups) = poetry.and_then(|p| p.get("group")).and_then(|g| g.as_table()) {
        tables.extend(groups.values().filter_map(|g| g.get("dependencies")?.as_table()));
    }
    for table in tables {
        deps.extend(table.iter().filter(|(name, _)| name.as_str() != "python").map(|(name, value)| {
            let (requirement, local) = match value {
                toml::Value::String(req) => (Some(req.as_str()), false),
                toml::Value::Table(t) => (
                    t.get("version").and_then(|v| v.as_str()),
                    ["path", "git", "url"].iter().any(|k| t.contains_key(*k)),
                ),
                _ => (None, false),
            };
            dependency(Ecosystem::PyPI, name, requirement, local, true, SOURCE)
        }));
    }
    deps
}

fn pipfile_deps(pipfile: &toml::Table) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for key in ["packages", "dev-packages"] {
        let Some(table) = pipfile.get(key).and_then(|t| t.as_table()) else { continue };
        for (name, value) in table {
            let (requirement, local) = match value {
                toml::Value::String(req) => (Some(req.as_str()), false),
                toml::Value::Table(t) => (
                    t.get("version").and_then(|v| v.as_str()),
                    ["path", "git", "file"].iter().any(|k| t.contains_key(*k)),
                ),
                _ => (None, false),
            };
            deps.push(dependency(Ecosystem::PyPI, name, requirement, local, true, "Pipfile"));
        }
    }
    deps
}

/// poetry.lock and uv.lock: `[[package]]` tables with `name` and `version`.
fn python_toml_lock(lock: &toml::Table, direct: &HashSet<String>, source: &str) -> Vec<Dependency> {
    let packages = lock.get("package").and_then(|p| p.as_array()).map(Vec::as_slice).unwrap_or_default();
    let deps = packages
        .iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?;
            let version = p.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let is_direct = direct.contains(&normalize_pypi(name));
            let origin = p.get("source");
            // uv marks the project itself (and workspace members) as editable / virtual.
            if origin.is_some_and(|s| ["editable", "virtual", "directory", "path"].iter().any(|k| s.get(*k).is_some()))
                || origin.and_then(|s| s.get("type")).and_then(|t| t.as_str()).is_some_and(|t| t == "directory")
            {
                return None;
            }
            let git = origin.is_some_and(|s| {
                s.get("git").is_some() || s.get("type").and_then(|t| t.as_str()).is_some_and(|t| t == "git")
            });
            Some(if git || !starts_with_digit(version) {
                unchecked(Ecosystem::PyPI, name, if git { "git" } else { version }, is_direct, source)
            } else {
                exact(Ecosystem::PyPI, name, version, is_direct, source)
            })
        })
        .collect();
    dedupe(deps)
}

fn pipfile_lock(lock: &serde_json::Value, direct: &HashSet<String>) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for section in ["default", "develop"] {
        let Some(map) = lock.get(section).and_then(|m| m.as_object()) else { continue };
        for (name, entry) in map {
            let is_direct = direct.contains(&normalize_pypi(name));
            match entry.get("version").and_then(|v| v.as_str()).and_then(|v| v.strip_prefix("==")) {
                Some(version) => deps.push(exact(Ecosystem::PyPI, name, version, is_direct, "Pipfile.lock")),
                None => deps.push(unchecked(Ecosystem::PyPI, name, "git / path", is_direct, "Pipfile.lock")),
            }
        }
    }
    dedupe(deps)
}

// ---------------------------------------------------------------- .NET

fn dotnet_dependencies(project: &Path) -> Option<Part> {
    let files = list_dir(project).map(|l| l.files).unwrap_or_default();
    let mut declared = Vec::new();
    let mut sources = Vec::new();
    let central = project
        .ancestors()
        .take(8)
        .map(|d| d.join("Directory.Packages.props"))
        .find(|p| p.is_file())
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|text| msbuild_items(&text, "PackageVersion"))
        .unwrap_or_default();
    let central: HashMap<String, String> =
        central.into_iter().filter_map(|(name, version)| Some((name.to_lowercase(), version?))).collect();
    for file in files.iter().filter(|f| DOTNET_MANIFESTS.iter().any(|ext| f.to_lowercase().ends_with(ext))) {
        let Ok(text) = fs::read_to_string(project.join(file)) else { continue };
        sources.push(file.clone());
        for (name, version) in msbuild_items(&text, "PackageReference") {
            let version = version.or_else(|| central.get(&name.to_lowercase()).cloned());
            let local = version.is_none();
            declared.push(dependency(Ecosystem::NuGet, &name, version.as_deref(), local, true, file));
        }
    }
    let direct: HashSet<String> = declared.iter().map(|d| d.name.to_lowercase()).collect();

    if let Some(lock) = read_json(&project.join("packages.lock.json")) {
        return Some((nuget_packages_lock(&lock), true, vec!["packages.lock.json".into()]));
    }
    let assets_path = project.join("obj").join("project.assets.json");
    if let Some(assets) = read_json(&assets_path) {
        let source = source_label(project, &assets_path);
        return Some((nuget_assets(&assets, &direct, &source), true, vec![source]));
    }
    (!sources.is_empty()).then(|| (dedupe(declared), false, sources))
}

/// `(Include, Version)` of every `<tag ...>` item, reading `Version` as attribute or child element.
fn msbuild_items(text: &str, tag: &str) -> Vec<(String, Option<String>)> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut items = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&open) {
        rest = &rest[start + open.len()..];
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let Some(end) = rest.find('>') else { break };
        let attributes = &rest[..end];
        let Some(name) = xml_attr(attributes, "Include").or_else(|| xml_attr(attributes, "Update")) else {
            continue;
        };
        let mut version = xml_attr(attributes, "Version").or_else(|| xml_attr(attributes, "VersionOverride"));
        if version.is_none() && !attributes.trim_end().ends_with('/') {
            let body = &rest[end + 1..rest.find(&close).unwrap_or(end + 1).max(end + 1)];
            version = body
                .find("<Version>")
                .and_then(|i| body[i + 9..].find("</Version>").map(|j| body[i + 9..i + 9 + j].trim().to_string()));
        }
        items.push((name, version));
    }
    items
}

fn xml_attr(attributes: &str, name: &str) -> Option<String> {
    let mut search = attributes;
    while let Some(i) = search.find(name) {
        let before_ok = search[..i].chars().last().is_none_or(char::is_whitespace);
        let after = search[i + name.len()..].trim_start();
        if before_ok && let Some(value) = after.strip_prefix('=') {
            let value = value.trim_start();
            let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let value = &value[1..];
            return value.find(quote).map(|end| value[..end].to_string());
        }
        search = &search[i + name.len()..];
    }
    None
}

fn nuget_packages_lock(lock: &serde_json::Value) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for framework in lock.get("dependencies").and_then(|d| d.as_object()).into_iter().flat_map(|m| m.values()) {
        for (name, entry) in framework.as_object().into_iter().flatten() {
            let kind = entry.get("type").and_then(|t| t.as_str()).unwrap_or("");
            if kind == "Project" {
                continue;
            }
            if let Some(version) = entry.get("resolved").and_then(|v| v.as_str()) {
                deps.push(exact(Ecosystem::NuGet, name, version, kind == "Direct", "packages.lock.json"));
            }
        }
    }
    dedupe(deps)
}

fn nuget_assets(assets: &serde_json::Value, direct: &HashSet<String>, source: &str) -> Vec<Dependency> {
    let mut direct: HashSet<String> = direct.clone();
    let frameworks = assets.get("project").and_then(|p| p.get("frameworks")).and_then(|f| f.as_object());
    for framework in frameworks.into_iter().flat_map(|m| m.values()) {
        if let Some(deps) = framework.get("dependencies").and_then(|d| d.as_object()) {
            direct.extend(deps.keys().map(|k| k.to_lowercase()));
        }
    }
    let mut deps = Vec::new();
    for (key, entry) in assets.get("libraries").and_then(|l| l.as_object()).into_iter().flatten() {
        if entry.get("type").and_then(|t| t.as_str()) != Some("package") {
            continue;
        }
        let Some((name, version)) = key.split_once('/') else { continue };
        deps.push(exact(Ecosystem::NuGet, name, version, direct.contains(&name.to_lowercase()), source));
    }
    dedupe(deps)
}

// ======================================================================== osv

const OSV_BATCH: usize = 1000;
/// Package versions looked up within this window are taken from the store.
const CHECK_TTL: i64 = 24 * 3600;
/// Advisory details are refetched when older than this.
const ADVISORY_TTL: i64 = 7 * 24 * 3600;

fn osv_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent("devclean")
        .build()
        .into()
}

/// Vulnerability ids per queried `(ecosystem, name, version)`, in query order.
fn osv_query_batch(agent: &ureq::Agent, packages: &[(Ecosystem, String, String)]) -> Result<Vec<Vec<String>>, String> {
    let queries: Vec<serde_json::Value> = packages
        .iter()
        .map(|(ecosystem, name, version)| {
            serde_json::json!({ "package": { "ecosystem": ecosystem.osv_name(), "name": name }, "version": version })
        })
        .collect();
    let body = serde_json::json!({ "queries": queries }).to_string();
    let text = agent
        .post("https://api.osv.dev/v1/querybatch")
        .header("Content-Type", "application/json")
        .send(body.as_str())
        .map_err(|e| format!("OSV query failed: {e}"))?
        .body_mut()
        .with_config()
        .limit(64 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("OSV query failed: {e}"))?;
    let response: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("OSV answer unreadable: {e}"))?;
    let results = response.get("results").and_then(|r| r.as_array()).ok_or("OSV answer has no results")?;
    if results.len() != packages.len() {
        return Err(format!("OSV answered {} of {} queries", results.len(), packages.len()));
    }
    Ok(results
        .iter()
        .map(|result| {
            result
                .get("vulns")
                .and_then(|v| v.as_array())
                .map(|vulns| vulns.iter().filter_map(|v| v.get("id")?.as_str().map(str::to_owned)).collect())
                .unwrap_or_default()
        })
        .collect())
}

fn osv_fetch_vuln(agent: &ureq::Agent, id: &str) -> Result<String, String> {
    agent
        .get(&format!("https://api.osv.dev/v1/vulns/{id}"))
        .call()
        .map_err(|e| format!("fetching {id} failed: {e}"))?
        .body_mut()
        .with_config()
        .limit(16 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("fetching {id} failed: {e}"))
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", text[..cut].trim_end()),
        None => text.to_string(),
    }
}

/// An OSV record as an [`Advisory`], plus its raw `affected` array for later fix lookups.
pub fn parse_osv_vuln(json: &str) -> Option<(Advisory, String)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let text = |key: &str| v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let strings = |value: Option<&serde_json::Value>, field: Option<&str>| -> Vec<String> {
        value
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
            .filter_map(|item| match field {
                Some(f) => item.get(f)?.as_str().map(str::to_owned),
                None => item.as_str().map(str::to_owned),
            })
            .collect()
    };
    let affected = v.get("affected").cloned().unwrap_or(serde_json::Value::Array(Vec::new()));
    let details = text("details");
    let mut summary = text("summary");
    if summary.is_empty() {
        summary = truncate_chars(details.lines().next().unwrap_or(""), 120);
    }
    let informational = affected
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|a| a.get("database_specific")?.get("informational")?.as_str().map(str::to_owned));
    if let Some(kind) = informational {
        summary = format!("[{kind}] {summary}");
    }

    let score = v
        .get("severity")
        .and_then(|s| s.as_array())
        .into_iter()
        .flatten()
        .filter(|s| s.get("type").and_then(|t| t.as_str()).is_some_and(|t| t.starts_with("CVSS_V3")))
        .find_map(|s| cvss3_base_score(s.get("score")?.as_str()?));
    let label = v.get("database_specific").and_then(|d| d.get("severity")).and_then(|s| s.as_str()).or_else(|| {
        affected.as_array().into_iter().flatten().find_map(|a| {
            ["ecosystem_specific", "database_specific"].iter().find_map(|k| a.get(*k)?.get("severity")?.as_str())
        })
    });
    let severity = match label.map(Severity::from_label) {
        Some(s) if s != Severity::Unknown => s,
        _ => score.map_or(Severity::Unknown, Severity::from_score),
    };

    let advisory = Advisory {
        id: v.get("id")?.as_str()?.to_string(),
        aliases: strings(v.get("aliases"), None),
        summary,
        details: truncate_chars(&details, 1500),
        severity,
        score,
        published: text("published"),
        modified: text("modified"),
        references: strings(v.get("references"), Some("url")),
        withdrawn: v.get("withdrawn").is_some_and(|w| !w.is_null()),
    };
    Some((advisory, affected.to_string()))
}

fn package_names_match(ecosystem: Ecosystem, a: &str, b: &str) -> bool {
    match ecosystem {
        Ecosystem::PyPI => normalize_pypi(a) == normalize_pypi(b),
        Ecosystem::NuGet => a.eq_ignore_ascii_case(b),
        _ => a == b,
    }
}

/// Loose version ordering that works for semver, PEP 440 and NuGet well enough to pick a fix:
/// numbers compare numerically, and a trailing text part (`-beta`, `rc1`) sorts before the release.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn tokens(v: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in v.trim_start_matches(['v', 'V']).chars() {
            if !c.is_ascii_alphanumeric() {
                out.push((false, String::new()));
                continue;
            }
            let digit = c.is_ascii_digit();
            match out.last_mut() {
                Some((d, s)) if *d == digit && !s.is_empty() => s.push(c),
                _ => out.push((digit, c.to_string())),
            }
        }
        out.retain(|(_, s)| !s.is_empty());
        out
    }
    let (ta, tb) = (tokens(a), tokens(b));
    for i in 0..ta.len().max(tb.len()) {
        let ordering = match (ta.get(i), tb.get(i)) {
            (Some((true, x)), Some((true, y))) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then_with(|| x.cmp(y))
            }
            (Some((true, _)), Some((false, _))) => Ordering::Greater,
            (Some((false, _)), Some((true, _))) => Ordering::Less,
            (Some((false, x)), Some((false, y))) => x.to_lowercase().cmp(&y.to_lowercase()),
            (Some((digit, _)), None) => if *digit { Ordering::Greater } else { Ordering::Less },
            (None, Some((digit, _))) => if *digit { Ordering::Less } else { Ordering::Greater },
            (None, None) => Ordering::Equal,
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

/// The version that fixes `version` of `name`, from an advisory's `affected` array.
pub fn osv_fixed_for(affected: &str, ecosystem: Ecosystem, name: &str, version: &str) -> Option<String> {
    use std::cmp::Ordering;
    let affected: serde_json::Value = serde_json::from_str(affected).ok()?;
    let mut candidates: Vec<String> = Vec::new();
    for entry in affected.as_array()? {
        let Some(package) = entry.get("package") else { continue };
        let eco = package.get("ecosystem").and_then(|e| e.as_str()).unwrap_or("");
        let pkg = package.get("name").and_then(|n| n.as_str()).unwrap_or("");
        if eco != ecosystem.osv_name() || !package_names_match(ecosystem, pkg, name) {
            continue;
        }
        for range in entry.get("ranges").and_then(|r| r.as_array()).into_iter().flatten() {
            let mut introduced: Option<String> = None;
            for event in range.get("events").and_then(|e| e.as_array()).into_iter().flatten() {
                if let Some(start) = event.get("introduced").and_then(|i| i.as_str()) {
                    introduced = Some(start.to_string());
                } else if let Some(fixed) = event.get("fixed").and_then(|f| f.as_str()) {
                    let after_start = introduced
                        .as_deref()
                        .is_none_or(|start| start == "0" || compare_versions(version, start) != Ordering::Less);
                    if after_start && compare_versions(version, fixed) == Ordering::Less {
                        return Some(fixed.to_string());
                    }
                    candidates.push(fixed.to_string());
                }
            }
        }
    }
    candidates.retain(|f| compare_versions(f, version) == Ordering::Greater);
    candidates.into_iter().min_by(|a, b| compare_versions(a, b))
}

/// CVSS v3.0 / v3.1 base score of a vector such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
pub fn cvss3_base_score(vector: &str) -> Option<f64> {
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let metrics: HashMap<&str, &str> = vector.split('/').skip(1).filter_map(|m| m.split_once(':')).collect();
    let changed = *metrics.get("S")? == "C";
    let av = match *metrics.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *metrics.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*metrics.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *metrics.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |key: &str| match metrics.get(key).copied() {
        Some("H") => Some(0.56),
        Some("L") => Some(0.22),
        Some("N") => Some(0.0),
        _ => None,
    };
    let iss: f64 = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability: f64 = 8.22 * av * ac * pr * ui;
    let raw = if changed { 1.08 * (impact + exploitability) } else { impact + exploitability };
    // CVSS 3.1 "Roundup": smallest number with one decimal that is >= the input.
    let roundup = |x: f64| {
        let scaled = (x * 100_000.0).round() as i64;
        if scaled % 10_000 == 0 { scaled as f64 / 100_000.0 } else { (scaled / 10_000 + 1) as f64 / 10.0 }
    };
    Some(roundup(raw.min(10.0)))
}

// ======================================================================== vulnerability scanning

type QueryFn<'a> = &'a (dyn Fn(&[(Ecosystem, String, String)]) -> Result<Vec<Vec<String>>, String> + Sync);
type FetchFn<'a> = &'a (dyn Fn(&str) -> Result<String, String> + Sync);

pub fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn spawn_vuln_scan(
    root: PathBuf,
    volume_roots: Vec<PathBuf>,
    db_path: PathBuf,
    force: bool,
    cancel: Arc<AtomicBool>,
    tx: Sender<VulnEvent>,
) {
    thread::spawn(move || {
        let error = match Store::open(&db_path) {
            Ok(mut store) => {
                let agent = osv_agent();
                let query = |packages: &[(Ecosystem, String, String)]| osv_query_batch(&agent, packages);
                let fetch = |id: &str| osv_fetch_vuln(&agent, id);
                vuln_scan(&root, &volume_roots, &mut store, force, &cancel, &tx, &query, &fetch)
            }
            Err(e) => Some(format!("cannot open the database: {e}")),
        };
        let _ = tx.send(VulnEvent::Finished { cancelled: cancel.load(Ordering::Relaxed), error });
    });
}

/// Every project below `root`, found by the same walk the relic scan uses.
fn discover_projects(
    root: &Path,
    volume_roots: &[PathBuf],
    cancel: &AtomicBool,
    tx: &Sender<VulnEvent>,
) -> Vec<(PathBuf, Vec<Language>)> {
    let (scan_tx, scan_rx) = mpsc::channel();
    // Relics are not measured here; the receiver is dropped so `walk` just discards them.
    let (measure_tx, _) = mpsc::channel();
    let mut projects = Vec::new();
    thread::scope(|scope| {
        scope.spawn(move || walk(root, volume_roots, cancel, &scan_tx, measure_tx));
        for event in scan_rx {
            match event {
                ScanEvent::Project { path, languages } => projects.push((path, languages)),
                ScanEvent::Progress { current, .. } => {
                    let _ = tx.send(VulnEvent::Progress { phase: "finding projects", current });
                }
                _ => {}
            }
        }
    });
    projects
}

/// Discover projects, read their dependencies, look up what the store doesn't know yet,
/// then save each project's status and write one VULNERABILITIES.md covering all of them into
/// `root`. Returns an error summary when
/// lookups failed, so a partial result never passes for a clean one.
#[allow(clippy::too_many_arguments)]
fn vuln_scan(
    root: &Path,
    volume_roots: &[PathBuf],
    store: &mut Store,
    force: bool,
    cancel: &AtomicBool,
    tx: &Sender<VulnEvent>,
    query: QueryFn,
    fetch: FetchFn,
) -> Option<String> {
    let cancelled = || cancel.load(Ordering::Relaxed);
    let projects = discover_projects(root, volume_roots, cancel, tx);
    let _ = tx.send(VulnEvent::Discovered(projects.len()));
    if cancelled() {
        return None;
    }

    let now = now_secs();
    let mut collected = Vec::with_capacity(projects.len());
    for (path, languages) in projects {
        let _ = tx.send(VulnEvent::Progress { phase: "reading dependencies", current: path.clone() });
        let deps = collect_dependencies(&path, &languages);
        collected.push((path, languages, deps));
    }

    type Key = (Ecosystem, String, String);
    let packages: BTreeSet<Key> = collected
        .iter()
        .flat_map(|(_, _, c)| c.deps.iter())
        .filter(|d| d.spec != SpecKind::Unchecked)
        .map(|d| (d.ecosystem, d.name.clone(), d.version.clone()))
        .collect();
    let mut to_query: Vec<Key> = Vec::new();
    for package in &packages {
        let fresh = !force && store.checked_since(package.0, &package.1, &package.2, now - CHECK_TTL).unwrap_or(false);
        if !fresh {
            to_query.push(package.clone());
        }
    }
    let _ = tx.send(VulnEvent::Packages { total: packages.len(), cached: packages.len() - to_query.len() });

    let mut errors: Vec<String> = Vec::new();
    let mut failed: HashSet<Key> = HashSet::new();
    let mut answered: Vec<(Key, Vec<String>)> = Vec::new();
    for chunk in to_query.chunks(OSV_BATCH) {
        if cancelled() {
            return None;
        }
        let _ = tx.send(VulnEvent::Progress { phase: "querying OSV.dev", current: root.to_path_buf() });
        match query(chunk) {
            Ok(results) => answered.extend(chunk.iter().cloned().zip(results)),
            Err(e) => {
                errors.push(e);
                failed.extend(chunk.iter().cloned());
            }
        }
    }

    // Fetch details of advisories the store doesn't have, or has only in an old copy.
    let mut wanted: Vec<String> = answered.iter().flat_map(|(_, ids)| ids.iter().cloned()).collect();
    wanted.sort();
    wanted.dedup();
    wanted.retain(|id| match store.advisory_meta(id) {
        Ok(Some((fetched_at, _, _))) => force || fetched_at < now - ADVISORY_TTL,
        _ => true,
    });
    let mut bad_ids: HashSet<String> = HashSet::new();
    let workers = wanted.len().clamp(1, 4);
    let chunk_size = wanted.len().div_ceil(workers).max(1);
    let fetched: Vec<(String, Result<String, String>)> = thread::scope(|scope| {
        let handles: Vec<_> = wanted
            .chunks(chunk_size)
            .map(|ids| {
                scope.spawn(move || {
                    let mut out = Vec::new();
                    for id in ids {
                        if cancelled() {
                            break;
                        }
                        let _ = tx.send(VulnEvent::Progress { phase: "fetching advisories", current: PathBuf::from(id) });
                        out.push((id.clone(), fetch(id)));
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    if cancelled() {
        return None;
    }
    for (id, result) in fetched {
        match result.map(|json| parse_osv_vuln(&json)) {
            Ok(Some((advisory, affected))) => {
                if let Err(e) = store.save_advisory(&advisory, &affected, now) {
                    errors.push(format!("database: {e}"));
                }
            }
            Ok(None) => {
                bad_ids.insert(id.clone());
                errors.push(format!("{id}: unreadable advisory"));
            }
            Err(e) => {
                bad_ids.insert(id);
                errors.push(e);
            }
        }
    }

    for (key, ids) in answered {
        let mut vulns = Vec::new();
        let mut complete = true;
        for id in &ids {
            match store.advisory_meta(id) {
                Ok(Some((_, withdrawn, affected))) => {
                    if !withdrawn {
                        vulns.push((id.clone(), osv_fixed_for(&affected, key.0, &key.1, &key.2)));
                    }
                }
                // A stale copy would still do; a missing one leaves this package unresolved.
                _ => complete = false,
            }
        }
        if complete {
            if let Err(e) = store.record_check(key.0, &key.1, &key.2, &vulns, now) {
                errors.push(format!("database: {e}"));
            }
        } else {
            failed.insert(key);
        }
    }

    let mut entries: Vec<ReportEntry> = Vec::with_capacity(collected.len());
    for (path, languages, deps) in collected {
        if cancelled() {
            return None;
        }
        let _ = tx.send(VulnEvent::Progress { phase: "saving results", current: path.clone() });
        match finish_project(store, &path, languages, &deps, &failed, now) {
            Ok((status, findings, failed_deps)) => {
                let _ = tx.send(VulnEvent::ProjectDone(status.clone(), findings.clone()));
                entries.push(ReportEntry { status, findings, collected: deps, failed: failed_deps });
            }
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    }

    // One report in the scan root; per-project reports from earlier scans are removed.
    let _ = tx.send(VulnEvent::Progress { phase: "writing report", current: root.to_path_buf() });
    for entry in &entries {
        if entry.status.path != root
            && let Err(e) = remove_generated(&entry.status.path, REPORT_FILE)
        {
            errors.push(format!("{}: {e}", entry.status.path.display()));
        }
    }
    let lookup_error = !failed.is_empty() || !errors.is_empty();
    match write_generated(root, REPORT_FILE, &render_root_report(root, &entries, lookup_error, now)) {
        Ok(path) => {
            let _ = tx.send(VulnEvent::ReportWritten(path));
        }
        Err(e) => errors.push(e),
    }

    errors.dedup();
    match errors.len() {
        0 => None,
        1 => errors.pop(),
        n => Some(format!("{} (and {} more problems)", errors[0], n - 1)),
    }
}

/// One scanned project, as the root report needs it.
struct ReportEntry {
    status: ProjectStatus,
    findings: Vec<Finding>,
    collected: Collected,
    /// Checked dependencies whose lookup failed.
    failed: Vec<Dependency>,
}

/// Persist one project's dependencies and derive its status from the store.
/// Returns the status, the findings and the dependencies whose lookup failed.
fn finish_project(
    store: &mut Store,
    path: &Path,
    languages: Vec<Language>,
    collected: &Collected,
    failed: &HashSet<(Ecosystem, String, String)>,
    now: i64,
) -> rusqlite::Result<(ProjectStatus, Vec<Finding>, Vec<Dependency>)> {
    store.replace_project_deps(path, &collected.deps)?;
    let findings = store.project_findings(path)?;
    let failed_deps: Vec<Dependency> = collected
        .deps
        .iter()
        .filter(|d| d.spec != SpecKind::Unchecked)
        .filter(|d| failed.contains(&(d.ecosystem, d.name.clone(), d.version.clone())))
        .cloned()
        .collect();
    let confirmed = findings.iter().filter(|f| f.confirmed).count();
    let possible = findings.len() - confirmed;
    let status = if confirmed > 0 {
        VulnStatus::Vulnerable
    } else if !failed_deps.is_empty() || collected.coverage == Coverage::None {
        VulnStatus::Incomplete
    } else if possible > 0 {
        VulnStatus::Possibly
    } else {
        VulnStatus::Safe
    };
    let mut project = ProjectStatus {
        path: path.to_path_buf(),
        languages,
        status,
        coverage: collected.coverage,
        dep_count: collected.deps.len(),
        vuln_count: confirmed,
        possible_count: possible,
        max_severity: findings.iter().map(|f| f.advisory.severity).max(),
        scanned_at: Some(now),
        relic_bytes: None,
        note: None,
    };
    if collected.coverage == Coverage::None {
        project.note = Some("no readable dependency list".into());
    }
    store.save_status(&project, now)?;
    Ok((project, findings, failed_deps))
}

// ======================================================================== report

const REPORT_FILE: &str = "VULNERABILITIES.md";
const REPORT_MARKER: &str = "<!-- generated by devclean";

const FIX_PLAN_FILE: &str = "FIX_PLAN.md";

/// Write a generated report unless a file of that name that devclean did not write is in the way.
fn write_generated(dir: &Path, file_name: &str, content: &str) -> Result<PathBuf, String> {
    let path = dir.join(file_name);
    if let Ok(existing) = fs::read_to_string(&path)
        && !existing.trim_start().starts_with(REPORT_MARKER)
    {
        return Err(format!("{file_name} exists and was not written by devclean; left unchanged"));
    }
    fs::write(&path, content).map_err(|e| format!("cannot write {file_name}: {e}"))?;
    Ok(path)
}

/// Delete a report devclean wrote earlier; a file it did not write, or no file, is left alone.
fn remove_generated(dir: &Path, file_name: &str) -> Result<(), String> {
    let path = dir.join(file_name);
    match fs::read_to_string(&path) {
        Ok(existing) if existing.trim_start().starts_with(REPORT_MARKER) => {
            fs::remove_file(&path).map_err(|e| format!("cannot remove old {file_name}: {e}"))
        }
        _ => Ok(()),
    }
}

/// Write FIX_PLAN.md for `report` into its root folder; returns the file and the number of packages.
pub fn write_fix_plan(report: &VulnReport) -> Result<(PathBuf, usize), String> {
    let packages = package_fixes(&report.findings).len();
    let path = write_generated(&report.root, FIX_PLAN_FILE, &render_fix_plan(report, now_secs()))?;
    Ok((path, packages))
}

/// Every finding of one package across all projects of a report.
struct PackageFix<'a> {
    ecosystem: Ecosystem,
    package: &'a str,
    findings: Vec<&'a Finding>,
    severity: Severity,
    /// Highest fixed version among the advisories; `None` when none publishes a fix.
    target: Option<&'a str>,
}

impl PackageFix<'_> {
    fn confirmed(&self) -> bool {
        self.findings.iter().any(|f| f.confirmed)
    }

    /// Distinct affected versions, lowest first.
    fn versions(&self) -> Vec<&str> {
        let mut versions: Vec<&str> = self.findings.iter().map(|f| f.version.as_str()).collect();
        versions.sort_by(|a, b| compare_versions(a, b));
        versions.dedup();
        versions
    }

    /// One entry per advisory, even when it hits several projects or versions.
    fn advisories(&self) -> Vec<&Finding> {
        let mut seen = HashSet::new();
        self.findings.iter().copied().filter(|f| seen.insert(f.advisory.id.as_str())).collect()
    }

    /// `(project, version, direct, confirmed)` once per project and version.
    fn uses(&self) -> Vec<(&Path, &str, bool, bool)> {
        let mut uses: Vec<(&Path, &str, bool, bool)> = Vec::new();
        for f in &self.findings {
            match uses.iter_mut().find(|u| u.0 == f.project && u.1 == f.version) {
                Some(entry) => {
                    entry.2 |= f.direct;
                    entry.3 |= f.confirmed;
                }
                None => uses.push((&f.project, &f.version, f.direct, f.confirmed)),
            }
        }
        uses.sort_by(|a, b| a.0.cmp(b.0).then_with(|| compare_versions(a.1, b.1)));
        uses
    }

    fn project_count(&self) -> usize {
        self.findings.iter().map(|f| &f.project).collect::<HashSet<_>>().len()
    }
}

/// Findings grouped by package, most urgent first.
fn package_fixes(findings: &[Finding]) -> Vec<PackageFix<'_>> {
    let mut groups: HashMap<(Ecosystem, &str), Vec<&Finding>> = HashMap::new();
    for finding in findings {
        groups.entry((finding.ecosystem, finding.package.as_str())).or_default().push(finding);
    }
    let mut fixes: Vec<PackageFix> = groups
        .into_iter()
        .map(|((ecosystem, package), findings)| PackageFix {
            ecosystem,
            package,
            severity: findings.iter().map(|f| f.advisory.severity).max().unwrap_or(Severity::Unknown),
            target: findings.iter().filter_map(|f| f.fixed_in.as_deref()).max_by(|a, b| compare_versions(a, b)),
            findings,
        })
        .collect();
    fixes.sort_by(|a, b| {
        b.confirmed()
            .cmp(&a.confirmed())
            .then(b.severity.cmp(&a.severity))
            .then_with(|| a.package.cmp(b.package))
            .then(a.ecosystem.cmp(&b.ecosystem))
    });
    fixes
}

/// A project path relative to the report root, `.` for the root itself.
fn relative_project(root: &Path, project: &Path) -> String {
    let relative = project.strip_prefix(root).unwrap_or(project);
    if relative.as_os_str().is_empty() { ".".into() } else { relative.display().to_string() }
}

/// One plan for every project below the report root: what to upgrade, to which version, where.
fn render_fix_plan(report: &VulnReport, now: i64) -> String {
    use std::fmt::Write;
    let mut md = String::new();
    let fixes = package_fixes(&report.findings);
    let (fixable, unfixable): (Vec<&PackageFix>, Vec<&PackageFix>) = fixes.iter().partition(|f| f.target.is_some());
    let scanned = report.projects.iter().filter_map(|p| p.scanned_at).max();

    let _ = writeln!(md, "{REPORT_MARKER}: rewritten on every fix plan export -->");
    let _ = writeln!(md, "# Fix plan\n");
    let _ = writeln!(md, "| | |\n|---|---|");
    let _ = writeln!(md, "| Root | `{}` |", report.root.display());
    let _ = writeln!(md, "| Generated | {} |", format_timestamp(now));
    if let Some(scanned) = scanned {
        let _ = writeln!(md, "| Latest scan | {} |", format_timestamp(scanned));
    }
    let _ = writeln!(
        md,
        "| Projects | {} checked: {} vulnerable, {} possibly, {} incomplete, {} safe |",
        report.projects.len(),
        report.count_status(VulnStatus::Vulnerable),
        report.count_status(VulnStatus::Possibly),
        report.count_status(VulnStatus::Incomplete),
        report.count_status(VulnStatus::Safe),
    );
    let _ = writeln!(md, "| Packages | {} to upgrade, {} without a published fix |", fixable.len(), unfixable.len());
    let _ = writeln!(md, "| Advisory data | [OSV.dev](https://osv.dev) |\n");

    let incomplete: Vec<&ProjectStatus> =
        report.projects.iter().filter(|p| p.status == VulnStatus::Incomplete).collect();
    if report.error.is_some() || !incomplete.is_empty() {
        let _ = writeln!(
            md,
            "> **Incomplete:** some dependencies could not be checked, so this plan may miss fixes. \
             See VULNERABILITIES.md and run the scan again."
        );
        if let Some(error) = &report.error {
            let _ = writeln!(md, ">\n> Scan error: {error}");
        }
        for project in &incomplete {
            let note = project.note.as_deref().map(|n| format!(": {n}")).unwrap_or_default();
            let _ = writeln!(md, ">\n> - `{}`{note}", relative_project(&report.root, &project.path));
        }
        md.push('\n');
    }

    if fixes.is_empty() {
        let _ = writeln!(md, "**Nothing to fix:** no known vulnerabilities in the checked dependencies.\n");
        return md;
    }

    let _ = writeln!(
        md,
        "Each package is upgraded to the highest fixed version among its advisories, so one step clears \
         all of them. On older release lines that can be a major-version bump: check the changelog. \
         ≈ marks a dependency without a lockfile entry whose declared range allows an affected version.\n"
    );
    let _ = writeln!(md, "## Summary\n");
    let _ = writeln!(md, "| Package | Ecosystem | Severity | In use | Upgrade to | Projects |\n|---|---|---|---|---|---:|");
    for fix in &fixes {
        let marker = if fix.confirmed() { "" } else { "≈ " };
        let _ = writeln!(
            md,
            "| {marker}`{}` | {} | {} | {} | {} | {} |",
            fix.package,
            fix.ecosystem.osv_name(),
            fix.severity.name(),
            fix.versions().join(", "),
            fix.target.unwrap_or("no fix published"),
            fix.project_count(),
        );
    }
    md.push('\n');

    let write_advisories = |md: &mut String, fix: &PackageFix| {
        for finding in fix.advisories() {
            let advisory = &finding.advisory;
            let fixed = finding.fixed_in.as_deref().map_or("no fix published".to_string(), |v| format!("fixed in {v}"));
            let summary = if advisory.summary.is_empty() { String::new() } else { format!(": {}", advisory.summary) };
            let _ = writeln!(
                md,
                "- [{}]({}) · {} · {fixed}{summary}",
                advisory.display_id(),
                advisory.url(),
                advisory.severity.name()
            );
        }
        md.push('\n');
    };

    if !fixable.is_empty() {
        let _ = writeln!(md, "## Upgrades\n");
        for fix in &fixable {
            let target = fix.target.unwrap_or_default();
            let _ = writeln!(md, "### `{}` → {target} ({}, {})\n", fix.package, fix.ecosystem.osv_name(), fix.severity.name());
            write_advisories(&mut md, fix);
            let unfixed: Vec<&str> =
                fix.advisories().iter().filter(|f| f.fixed_in.is_none()).map(|f| f.advisory.display_id()).collect();
            if !unfixed.is_empty() {
                let _ = writeln!(md, "> No fix published yet for {}: upgrading does not clear it.\n", unfixed.join(", "));
            }
            let _ = writeln!(md, "| Project | Version | Kind | Command |\n|---|---|---|---|");
            let hint = fix.ecosystem.upgrade_hint(fix.package, target);
            for (project, version, direct, confirmed) in fix.uses() {
                let marker = if confirmed { "" } else { "≈ " };
                let kind = if direct { "direct" } else { "transitive" };
                let _ = writeln!(md, "| `{}` | {marker}{version} | {kind} | `{hint}` |", relative_project(&report.root, project));
            }
            md.push('\n');
        }
    }

    if !unfixable.is_empty() {
        let _ = writeln!(md, "## No fix published\n");
        let _ = writeln!(md, "No fixed version exists yet. Replace the package, remove it, or watch the advisories.\n");
        for fix in &unfixable {
            let _ = writeln!(md, "### `{}` ({}, {})\n", fix.package, fix.ecosystem.osv_name(), fix.severity.name());
            write_advisories(&mut md, fix);
            let _ = writeln!(md, "| Project | Version | Kind |\n|---|---|---|");
            for (project, version, direct, confirmed) in fix.uses() {
                let marker = if confirmed { "" } else { "≈ " };
                let kind = if direct { "direct" } else { "transitive" };
                let _ = writeln!(md, "| `{}` | {marker}{version} | {kind} |", relative_project(&report.root, project));
            }
            md.push('\n');
        }
    }
    md
}

/// `lockfile` for files holding resolved versions, `manifest` for everything else.
fn source_kind(source: &str) -> &'static str {
    const LOCKFILES: [&str; 8] = [
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "project.assets.json",
    ];
    let name = Path::new(source).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if LOCKFILES.iter().any(|l| name.eq_ignore_ascii_case(l)) { "lockfile" } else { "manifest" }
}

/// A dependency's source file as shown in the root report: relative to `root` when below it.
fn root_source(root: &Path, project: &Path, source: &str) -> String {
    relative_project(root, &project.join(source))
}

/// The single VULNERABILITIES.md for everything below `root`. Each finding names the manifest
/// or lockfile it was read from; an advisory hitting the same package version in several
/// files is listed once with all of them.
fn render_root_report(root: &Path, entries: &[ReportEntry], lookup_error: bool, now: i64) -> String {
    use std::fmt::Write;
    let mut md = String::new();
    let date = format_timestamp(now);
    let count = |status: VulnStatus| entries.iter().filter(|e| e.status.status == status).count();

    let mut files: Vec<String> = entries
        .iter()
        .flat_map(|e| e.collected.sources.iter().map(|s| root_source(root, &e.status.path, s)))
        .collect();
    files.sort();
    files.dedup();
    let lockfiles = files.iter().filter(|f| source_kind(f) == "lockfile").count();
    let checked: usize =
        entries.iter().map(|e| e.collected.deps.iter().filter(|d| d.spec != SpecKind::Unchecked).count()).sum();
    let unchecked: usize = entries.iter().map(|e| e.collected.deps.len()).sum::<usize>() - checked;

    let _ = writeln!(md, "{REPORT_MARKER}: rewritten on every dependency scan -->");
    let _ = writeln!(md, "# Vulnerability report\n");
    let _ = writeln!(md, "| | |\n|---|---|");
    let _ = writeln!(md, "| Root | `{}` |", root.display());
    let _ = writeln!(md, "| Scanned | {date} |");
    let _ = writeln!(
        md,
        "| Projects | {} checked: {} vulnerable, {} possibly, {} incomplete, {} safe |",
        entries.len(),
        count(VulnStatus::Vulnerable),
        count(VulnStatus::Possibly),
        count(VulnStatus::Incomplete),
        count(VulnStatus::Safe),
    );
    let _ = writeln!(md, "| Files read | {}: {lockfiles} lockfiles, {} manifests |", files.len(), files.len() - lockfiles);
    let _ = writeln!(md, "| Dependencies | {checked} checked, {unchecked} unchecked |");
    let _ = writeln!(md, "| Advisory data | [OSV.dev](https://osv.dev) (GitHub Advisory DB, RustSec, PyPA, …) |\n");

    let incomplete: Vec<&ReportEntry> = entries.iter().filter(|e| e.status.status == VulnStatus::Incomplete).collect();
    if lookup_error || !incomplete.is_empty() {
        let _ = writeln!(
            md,
            "> **Incomplete:** some dependencies could not be checked (network or OSV.dev error, or no \
             readable dependency list). This report does not show that they are safe. Run the scan again."
        );
        for entry in &incomplete {
            let note = entry.status.note.as_deref().map(|n| format!(": {n}")).unwrap_or_default();
            let _ = writeln!(md, ">\n> - `{}`{note}", relative_project(root, &entry.status.path));
        }
        md.push('\n');
    }

    // Group by (advisory, package version, confirmed), keeping every place it was found.
    type Use<'a> = (&'a ReportEntry, &'a Finding);
    let mut groups: Vec<Vec<Use>> = Vec::new();
    let mut index: HashMap<(&str, Ecosystem, &str, &str, bool), usize> = HashMap::new();
    for entry in entries {
        for finding in &entry.findings {
            let key = (
                finding.advisory.id.as_str(),
                finding.ecosystem,
                finding.package.as_str(),
                finding.version.as_str(),
                finding.confirmed,
            );
            let slot = *index.entry(key).or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
            groups[slot].push((entry, finding));
        }
    }
    groups.sort_by(|a, b| {
        let (fa, fb) = (a[0].1, b[0].1);
        fb.advisory
            .severity
            .cmp(&fa.advisory.severity)
            .then_with(|| fa.package.cmp(&fb.package))
            .then_with(|| compare_versions(&fa.version, &fb.version))
            .then_with(|| fa.advisory.id.cmp(&fb.advisory.id))
    });
    let (confirmed, possible): (Vec<&Vec<Use>>, Vec<&Vec<Use>>) = groups.iter().partition(|g| g[0].1.confirmed);

    if groups.is_empty() {
        if !lookup_error && incomplete.is_empty() {
            let _ = writeln!(md, "**No known vulnerabilities** in the checked dependencies as of {date}.\n");
        }
    } else {
        let _ = writeln!(md, "## Summary\n\n| Severity | Confirmed | Range allows |\n|---|---:|---:|");
        for severity in Severity::DESCENDING {
            let c = confirmed.iter().filter(|g| g[0].1.advisory.severity == severity).count();
            let p = possible.iter().filter(|g| g[0].1.advisory.severity == severity).count();
            if c + p > 0 {
                let _ = writeln!(md, "| {} | {c} | {p} |", severity.name());
            }
        }
        md.push('\n');
    }
    if entries.iter().any(|e| e.status.coverage == Coverage::Partial) {
        let _ = writeln!(
            md,
            "Some projects have no lockfile, so their versions come from manifest declarations. Transitive \
             dependencies of those manifests are not covered, and ranges are checked at the lowest version \
             they allow. Add a lockfile for a complete check.\n"
        );
    }

    let section = |md: &mut String, title: &str, intro: &str, items: &[&Vec<Use>]| {
        if items.is_empty() {
            return;
        }
        let _ = writeln!(md, "## {title}\n");
        if !intro.is_empty() {
            let _ = writeln!(md, "{intro}\n");
        }
        for severity in Severity::DESCENDING {
            let group: Vec<&&Vec<Use>> = items.iter().filter(|g| g[0].1.advisory.severity == severity).collect();
            if group.is_empty() {
                continue;
            }
            let _ = writeln!(md, "### {}\n", severity.name());
            for uses in group {
                write_finding(md, root, uses);
            }
        }
    };
    section(&mut md, "Vulnerabilities", "", &confirmed);
    section(
        &mut md,
        "Range allows a vulnerable version",
        "These dependencies have no lockfile entry. Their declared range includes an affected version, so \
         the version that is really installed may or may not be affected. Pin or raise the lower bound \
         of the range to the fixed version.",
        &possible,
    );

    let _ = writeln!(md, "## Projects\n");
    let _ = writeln!(md, "| Project | Status | Coverage | Read from | Dependencies |\n|---|---|---|---|---|");
    for entry in entries {
        let sources = if entry.collected.sources.is_empty() {
            "—".to_string()
        } else {
            entry
                .collected
                .sources
                .iter()
                .map(|s| format!("`{}` ({})", root_source(root, &entry.status.path, s), source_kind(s)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let unchecked = entry.collected.deps.iter().filter(|d| d.spec == SpecKind::Unchecked).count();
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {sources} | {} checked, {unchecked} unchecked |",
            relative_project(root, &entry.status.path),
            entry.status.status.label(),
            entry.status.coverage.as_str(),
            entry.collected.deps.len() - unchecked,
        );
    }
    md.push('\n');

    let dep_line = |entry: &ReportEntry, dep: &Dependency, what: &str| {
        let source = root_source(root, &entry.status.path, &dep.source);
        format!("- {} `{}` {what} in `{source}` ({})", dep.ecosystem.osv_name(), dep.name, source_kind(&dep.source))
    };
    let failed: Vec<String> =
        entries.iter().flat_map(|e| e.failed.iter().map(move |d| dep_line(e, d, &d.version))).collect();
    if !failed.is_empty() {
        let _ = writeln!(md, "## Lookup failed\n");
        for line in failed {
            let _ = writeln!(md, "{line}");
        }
        md.push('\n');
    }
    let unchecked: Vec<String> = entries
        .iter()
        .flat_map(|e| {
            e.collected.deps.iter().filter(|d| d.spec == SpecKind::Unchecked).map(move |d| {
                let requirement = if d.requirement.is_empty() { "no version" } else { d.requirement.as_str() };
                dep_line(e, d, &format!("({requirement})"))
            })
        })
        .collect();
    if !unchecked.is_empty() {
        let _ = writeln!(md, "## Unchecked dependencies\n");
        let _ = writeln!(md, "No registry version to check (git, path, workspace or missing version).\n");
        for line in unchecked {
            let _ = writeln!(md, "{line}");
        }
        md.push('\n');
    }
    md
}

/// One advisory on one package version, followed by every file it was found in.
fn write_finding(md: &mut String, root: &Path, uses: &[(&ReportEntry, &Finding)]) {
    use std::fmt::Write;
    let finding = uses[0].1;
    let advisory = &finding.advisory;
    let _ = writeln!(md, "#### `{}` {}: {}\n", finding.package, finding.version, advisory.display_id());
    if !advisory.summary.is_empty() {
        let _ = writeln!(md, "{}\n", advisory.summary);
    }
    let aliases = advisory.aliases.iter().filter(|a| **a != advisory.id).cloned().collect::<Vec<_>>().join(", ");
    let _ = write!(md, "- **Advisory:** [{}]({})", advisory.id, advisory.url());
    if !aliases.is_empty() {
        let _ = write!(md, " (also {aliases})");
    }
    md.push('\n');
    let score = advisory.score.map(|s| format!(" (CVSS {s:.1})")).unwrap_or_default();
    let _ = writeln!(md, "- **Severity:** {}{score}", advisory.severity.name());
    let _ = writeln!(md, "- **Package:** {} `{}` {}", finding.ecosystem.osv_name(), finding.package, finding.version);
    match &finding.fixed_in {
        Some(fixed) => {
            let hint = finding.ecosystem.upgrade_hint(&finding.package, fixed);
            let _ = writeln!(md, "- **Fixed in:** {fixed} (`{hint}`)");
        }
        None => {
            let _ = writeln!(md, "- **Fixed in:** no fixed version published");
        }
    }
    if !advisory.published.is_empty() {
        let _ = writeln!(md, "- **Published:** {}", advisory.published.get(..10).unwrap_or(&advisory.published));
    }
    let _ = writeln!(md, "- **Found in:**");
    let mut seen = HashSet::new();
    for (entry, f) in uses {
        let source = root_source(root, &entry.status.path, &f.source);
        if !seen.insert(source.clone()) {
            continue;
        }
        let kind = if f.direct { "direct" } else { "transitive" };
        let declared = if f.confirmed {
            String::new()
        } else {
            entry
                .collected
                .deps
                .iter()
                .find(|d| d.ecosystem == f.ecosystem && d.name == f.package && d.version == f.version)
                .map(|d| format!(", declared `{}`, checked at {}", d.requirement, d.version))
                .unwrap_or_default()
        };
        let _ = writeln!(md, "  - `{source}` ({}, {kind}{declared})", source_kind(&f.source));
    }
    let details = advisory.details.trim();
    if !details.is_empty() && details != advisory.summary {
        let short = truncate_chars(details, 600);
        md.push('\n');
        for line in short.lines() {
            let _ = writeln!(md, "> {line}");
        }
    }
    let references: Vec<&String> = advisory.references.iter().take(5).collect();
    if !references.is_empty() {
        md.push('\n');
        for url in references {
            let _ = writeln!(md, "- <{url}>");
        }
    }
    md.push('\n');
}

/// `2026-11-28 14:03 UTC` from Unix seconds.
pub fn format_timestamp(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

// ======================================================================== formatting

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    match unit {
        0 => format!("{bytes} B"),
        _ if value >= 100.0 => format!("{value:.0} {}", UNITS[unit]),
        _ => format!("{value:.1} {}", UNITS[unit]),
    }
}

pub fn human_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn human_duration(d: Duration) -> String {
    match d.as_secs() {
        0..60 => format!("{:.1}s", d.as_secs_f64()),
        s => format!("{}m{:02}s", s / 60, s % 60),
    }
}

// ======================================================================== drawing

const ACCENT: Color = Color::Rgb(110, 231, 183);
const DANGER: Color = Color::Rgb(248, 113, 113);
const WARN: Color = Color::Rgb(251, 191, 36);
const MUTED: Color = Color::Rgb(120, 125, 140);
const FAINT: Color = Color::Rgb(60, 64, 76);
const SELECTION: Color = Color::Rgb(38, 44, 58);
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

fn chip(text: &str, color: Color) -> Span<'static> {
    Span::styled(format!(" {text} "), Style::new().fg(Color::Black).bg(color).add_modifier(Modifier::BOLD))
}

fn panel(title: &str, focused: bool) -> Block<'static> {
    let color = if focused { ACCENT } else { FAINT };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(color))
        .title(Span::styled(format!(" {title} "), Style::new().fg(if focused { ACCENT } else { MUTED }).bold()))
}

/// A thin horizontal meter, `ratio` of `width` filled.
fn meter(width: u16, ratio: f64, color: Color) -> Vec<Span<'static>> {
    let filled = ((width as f64) * ratio.clamp(0.0, 1.0)).round() as usize;
    let empty = (width as usize).saturating_sub(filled);
    vec![Span::styled("━".repeat(filled), Style::new().fg(color)), Span::styled("━".repeat(empty), Style::new().fg(FAINT))]
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect { x: area.x + (area.width - width) / 2, y: area.y + (area.height - height) / 2, width, height }
}

fn spinner(app: &App) -> &'static str {
    SPINNER[app.tick % SPINNER.len()]
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let [header, body, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(1)]).areas(frame.area());
    let [left, right] = Layout::horizontal([Constraint::Percentage(38), Constraint::Percentage(62)]).areas(body);
    let [location, overview, breakdown, list] = Layout::vertical([
        Constraint::Length(7),
        Constraint::Length(5),
        Constraint::Length(9),
        Constraint::Fill(1),
    ])
    .areas(right);

    draw_header(frame, header, app);
    draw_tree(frame, left, app);
    draw_location(frame, location, app);
    match app.panel {
        Panel::Relics => {
            draw_overview(frame, overview, app);
            draw_breakdown(frame, breakdown, app);
            draw_relics(frame, list, app);
        }
        Panel::Vulns => {
            draw_vuln_overview(frame, overview, app);
            draw_vuln_breakdown(frame, breakdown, app);
            draw_vulns(frame, list, app);
        }
    }
    draw_footer(frame, footer, app);

    match &app.mode {
        Mode::Confirm => draw_confirm(frame, app),
        Mode::GoTo(input) => draw_goto(frame, input),
        Mode::Help => draw_help(frame),
        Mode::Projects(filter) => {
            let filter = filter.clone();
            draw_projects(frame, app, &filter);
        }
        Mode::Normal => {}
    }
    if app.clean.is_some() {
        draw_cleaning(frame, app);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let status = if app.scan.is_some() {
        let dirs = app.report.as_ref().map_or(0, |r| r.dirs_scanned);
        Line::from(vec![
            Span::styled(format!("{} scanning ", spinner(app)), Style::new().fg(WARN)),
            Span::styled(format!("{} dirs ", human_count(dirs)), Style::new().fg(MUTED)),
        ])
    } else if app.clean.is_some() {
        Line::from(Span::styled(format!("{} cleaning ", spinner(app)), Style::new().fg(DANGER)))
    } else if let (Some(job), Some(report)) = (&app.vuln_job, &app.vulns) {
        let mut spans = vec![Span::styled(format!("{} {} ", spinner(app), job.phase), Style::new().fg(WARN))];
        if let Some(found) = report.discovered.filter(|&n| n > 0) {
            spans.push(Span::styled(format!("· {}/{found} projects ", report.projects.len()), Style::new().fg(MUTED)));
        }
        if report.packages_total > 0 {
            spans.push(Span::styled(
                format!("· {} packages ({} cached) ", report.packages_total, report.packages_cached),
                Style::new().fg(MUTED),
            ));
        }
        Line::from(spans)
    } else {
        Line::from(Span::styled("? help  q quit ", Style::new().fg(MUTED)))
    };
    let [left, right] =
        Layout::horizontal([Constraint::Fill(1), Constraint::Length(status.width() as u16)]).areas(area);

    let path = app.tree.selected().map(|n| n.path.display().to_string()).unwrap_or_default();
    let title = Line::from(vec![
        Span::styled(" ▞ devclean ", Style::new().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw(" "),
        chip(&app.platform.label(), app.platform.color()),
        Span::raw("  "),
        Span::styled(path, Style::new().fg(Color::White)),
    ]);
    frame.render_widget(Paragraph::new(title), left);
    frame.render_widget(Paragraph::new(status), right);
}

fn draw_tree(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Focus::Tree && app.mode == Mode::Normal;
    let hidden = if app.tree.show_hidden { " .hidden shown " } else { " .hidden off " };
    let block = panel("Explorer", focused).title(Line::from(Span::styled(hidden, Style::new().fg(MUTED))).right_aligned());

    let known = &app.known;
    let tree = &mut app.tree;
    let items: Vec<ListItem> = tree
        .nodes
        .iter()
        .map(|node| {
            let mut spans = vec![Span::raw("  ".repeat(node.depth))];
            let arrow = match (node.leaf, node.expanded) {
                (true, _) => "  ",
                (false, true) => "▾ ",
                (false, false) => "▸ ",
            };
            spans.push(Span::styled(arrow, Style::new().fg(MUTED)));
            if let Some(root) = &node.root {
                spans.push(Span::styled(format!("{} ", root.kind.icon()), Style::new().fg(root.kind.color())));
                spans.push(Span::styled(node.name.clone(), Style::new().fg(Color::White).bold()));
                if let Some(volume) = root.volume.as_ref().filter(|v| **v != node.name) {
                    spans.push(Span::styled(format!("  {volume}"), Style::new().fg(MUTED)));
                }
                if root.kind == RootKind::Home {
                    spans.push(Span::styled(format!("  {}", node.path.display()), Style::new().fg(FAINT)));
                }
            } else {
                let style = match (node.relic, node.hidden, node.languages.is_empty()) {
                    (Some(_), _, _) => Style::new().fg(DANGER),
                    (None, true, _) => Style::new().fg(MUTED),
                    (None, false, false) => Style::new().fg(Color::White).bold(),
                    (None, false, true) => Style::new().fg(Color::Gray),
                };
                spans.push(Span::styled(node.name.clone(), style));
            }
            for language in &node.languages {
                spans.push(Span::raw(" "));
                spans.push(chip(language.tag(), language.color()));
            }
            if node.relic.is_some() {
                spans.push(Span::styled("  ✖ relic", Style::new().fg(DANGER).italic()));
            }
            if let Some(status) = known.get(&node.path).filter(|s| s.status != VulnStatus::Unscanned) {
                spans.push(Span::raw(" "));
                spans.extend(status_badge(status));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(Style::new().bg(SELECTION))
        .highlight_symbol(Span::styled("▌", Style::new().fg(ACCENT)))
        .scroll_padding(3);
    frame.render_stateful_widget(list, area, &mut tree.state);
}

fn draw_location(frame: &mut Frame, area: Rect, app: &App) {
    let block = panel("Location", false);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(node) = app.tree.selected() else { return };

    let label = |text: &str| Span::styled(format!("{text:<8}"), Style::new().fg(MUTED));
    let mut lines = vec![Line::from(Span::styled(node.path.display().to_string(), Style::new().fg(Color::White).bold()))];

    if let Some(root) = app.tree.volume_for(&node.path) {
        let mut spans = vec![
            label("Volume"),
            Span::styled(format!("{} ", root.kind.icon()), Style::new().fg(root.kind.color())),
            Span::styled(root.kind.name(), Style::new().fg(root.kind.color())),
            Span::styled(format!("  {}", root.path.display()), Style::new().fg(Color::Gray)),
        ];
        for extra in [&root.volume, &root.fs_type].into_iter().flatten() {
            spans.push(Span::styled(format!(" · {extra}"), Style::new().fg(MUTED)));
        }
        lines.push(Line::from(spans));

        if let Some(Some((total, free))) = app.disk.get(&root.path) {
            let used = 1.0 - *free as f64 / *total as f64;
            let color = if used > 0.9 {
                DANGER
            } else if used > 0.75 {
                WARN
            } else {
                ACCENT
            };
            let text = format!("  {} free of {}  ({:.0}% used)", human_bytes(*free), human_bytes(*total), used * 100.0);
            let width = inner.width.saturating_sub(8 + text.chars().count() as u16).clamp(6, 40);
            let mut spans = vec![label("Disk")];
            spans.extend(meter(width, used, color));
            spans.push(Span::styled(text, Style::new().fg(Color::Gray)));
            lines.push(Line::from(spans));
        }
    }

    let mut status = vec![label("Status")];
    if let Some(language) = node.relic {
        status.push(chip("relic", DANGER));
        status.push(Span::styled(
            format!(" build output of a {} project — clean will remove it", language.name()),
            Style::new().fg(DANGER),
        ));
    } else if !node.languages.is_empty() {
        for language in &node.languages {
            status.push(chip(language.tag(), language.color()));
            status.push(Span::raw(" "));
        }
        let names: Vec<&str> = node.languages.iter().map(|l| l.name()).collect();
        status.push(Span::styled(format!("{} project", names.join(" + ")), Style::new().fg(Color::White)));
    } else if node.python_scope {
        status.push(Span::styled("inside a Python project", Style::new().fg(Language::Python.color())));
    } else {
        status.push(Span::styled("folder — scanning looks for projects below it", Style::new().fg(MUTED)));
    }
    lines.push(Line::from(status));

    if let Some(known) = app.known.get(&node.path) {
        let mut deps = vec![label("Deps")];
        if known.status == VulnStatus::Unscanned {
            deps.push(Span::styled("not checked yet — press v", Style::new().fg(MUTED)));
        } else {
            deps.extend(status_badge(known));
            deps.push(Span::styled(
                format!(
                    "  {} deps · {} coverage · {}",
                    known.dep_count,
                    known.coverage.as_str(),
                    known.scanned_at.map(format_timestamp).unwrap_or_default()
                ),
                Style::new().fg(Color::Gray),
            ));
        }
        if let Some(bytes) = known.relic_bytes.filter(|&b| b > 0) {
            deps.push(Span::styled(format!(" · {} relics", human_bytes(bytes)), Style::new().fg(MUTED)));
        }
        if let Some(note) = &known.note {
            deps.push(Span::styled(format!("  ⚠ {note}"), Style::new().fg(WARN)));
        }
        lines.push(Line::from(deps));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

/// `▲ 3 HIGH`, `◇ 1 possibly`, `✔`, `? incomplete`: a project's dependency status at a glance.
fn status_badge(status: &ProjectStatus) -> Vec<Span<'static>> {
    let color = match status.status {
        VulnStatus::Vulnerable | VulnStatus::Possibly => status.max_severity.map_or(status.status.color(), Severity::color),
        other => other.color(),
    };
    let text = match status.status {
        VulnStatus::Vulnerable => format!(
            "{} {} {}",
            status.status.glyph(),
            status.vuln_count,
            status.max_severity.map_or("", Severity::tag)
        ),
        VulnStatus::Possibly => format!("{} {} possibly", status.status.glyph(), status.possible_count),
        VulnStatus::Safe => status.status.glyph().to_string(),
        other => format!("{} {}", other.glyph(), other.label()),
    };
    vec![Span::styled(text, Style::new().fg(color).bold())]
}

fn draw_vuln_overview(frame: &mut Frame, area: Rect, app: &App) {
    let report = app.vulns.as_ref();
    let value = |f: &dyn Fn(&VulnReport) -> String| report.map_or_else(|| "—".to_string(), f);
    let tiles = [
        (
            "PROJECTS",
            value(&|r| human_count(r.projects.len() as u64)),
            report.and_then(|r| r.discovered).filter(|&n| n > 0).map_or("checked".into(), |n| format!("of {n}")),
            Color::White,
        ),
        (
            "VULNERABLE",
            value(&|r| human_count(r.count_status(VulnStatus::Vulnerable) as u64)),
            report.map_or(String::new(), |r| format!("{} safe", r.count_status(VulnStatus::Safe))),
            Severity::High.color(),
        ),
        (
            "FINDINGS",
            value(&|r| human_count(r.confirmed_count() as u64)),
            report.map_or(String::new(), |r| format!("+{} possible", r.findings.len() - r.confirmed_count())),
            DANGER,
        ),
        (
            "CACHED",
            value(&|r| r.cached_ratio().map_or("—".into(), |c| format!("{:.0}%", c * 100.0))),
            report.map_or(String::new(), |r| match r.discovered {
                None => "stored results".into(),
                Some(_) => format!("of {} packages", human_count(r.packages_total as u64)),
            }),
            ACCENT,
        ),
    ];
    let areas = Layout::horizontal([Constraint::Fill(1); 4]).split(area);
    for ((title, big, small, color), tile) in tiles.into_iter().zip(areas.iter()) {
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(FAINT))
            .title(Span::styled(format!(" {title} "), Style::new().fg(MUTED)));
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(big, Style::new().fg(color).bold())),
            Line::from(Span::styled(small, Style::new().fg(MUTED))),
        ];
        frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center).block(block), *tile);
    }
}

fn draw_vuln_breakdown(frame: &mut Frame, area: Rect, app: &App) {
    let block = panel("Severity", false);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(report) = &app.vulns else {
        let hint = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Cargo.lock · package-lock / pnpm / yarn · poetry / uv / Pipfile / requirements · NuGet",
                Style::new().fg(MUTED),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("Pick a folder, then ", Style::new().fg(MUTED)),
                chip("v", ACCENT),
                Span::styled(" check dependencies against OSV.dev", Style::new().fg(MUTED)),
            ]),
        ];
        frame.render_widget(Paragraph::new(hint).alignment(Alignment::Center), inner);
        return;
    };
    let most = Severity::DESCENDING.iter().map(|&s| report.severity_counts(s).0).max().unwrap_or(0).max(1);
    let bar_width = inner.width.saturating_sub(6 + 10 + 16 + 14 + 1).max(4);
    let mut lines = Vec::new();
    for severity in Severity::DESCENDING {
        let (confirmed, possible) = report.severity_counts(severity);
        let mut spans = vec![
            chip(severity.tag(), severity.color()),
            Span::styled(format!(" {:<9}", severity.name()), Style::new().fg(severity.color())),
        ];
        spans.extend(meter(bar_width, confirmed as f64 / most as f64, severity.color()));
        spans.push(Span::styled(format!(" {confirmed:>5} confirmed"), Style::new().fg(Color::White).bold()));
        spans.push(Span::styled(format!(" {possible:>4} possible"), Style::new().fg(MUTED)));
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(""));
    let mut statuses = Vec::new();
    for status in [VulnStatus::Vulnerable, VulnStatus::Possibly, VulnStatus::Incomplete, VulnStatus::Safe] {
        if !statuses.is_empty() {
            statuses.push(Span::styled("  ·  ", Style::new().fg(FAINT)));
        }
        statuses.push(Span::styled(format!("{} ", status.glyph()), Style::new().fg(status.color())));
        statuses.push(Span::styled(format!("{} {}", report.count_status(status), status.label()), Style::new().fg(Color::Gray)));
    }
    lines.push(Line::from(statuses));
    if let Some(error) = &report.error {
        lines.push(Line::from(Span::styled(format!("⚠ {error}"), Style::new().fg(WARN))));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_vulns(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Focus::List && app.mode == Mode::Normal;
    let mut block = panel("Vulnerabilities", focused);
    let Some(report) = &app.vulns else {
        frame.render_widget(block, area);
        return;
    };
    let title = format!(
        " {} confirmed · {} possible · {} projects ",
        report.confirmed_count(),
        report.findings.len() - report.confirmed_count(),
        report.projects.len()
    );
    block = block.title(Line::from(Span::styled(title, Style::new().fg(MUTED))).right_aligned());
    let selected = app.vuln_state.selected().and_then(|i| report.findings.get(i));
    if let Some(job) = &app.vuln_job {
        let current = job.current.display().to_string();
        block = block.title_bottom(Span::styled(format!(" {} {current} ", spinner(app)), Style::new().fg(WARN)));
    } else if let Some(finding) = selected.filter(|_| focused) {
        let fix = finding.fixed_in.as_ref().map_or("no fix published".to_string(), |f| format!("fixed in {f}"));
        block = block.title_bottom(Span::styled(
            format!(" {} · {} · {fix} ", finding.advisory.id, finding.advisory.summary),
            Style::new().fg(Color::Gray),
        ));
    } else {
        let when = if report.discovered.is_none() { "stored results".to_string() } else { human_duration(report.elapsed()) };
        block = block.title_bottom(Span::styled(
            format!(" {} · {when} ", report.root.display()),
            Style::new().fg(FAINT),
        ));
    }

    if report.findings.is_empty() {
        let message = if report.running() {
            Span::styled("checking dependencies…", Style::new().fg(MUTED))
        } else if report.error.is_some() || report.count_status(VulnStatus::Incomplete) > 0 {
            Span::styled("No findings, but some lookups were incomplete — not a clean bill of health", Style::new().fg(WARN).bold())
        } else if report.projects.is_empty() {
            Span::styled("No dependency scans here yet — press v", Style::new().fg(MUTED))
        } else {
            Span::styled("✔ No known vulnerabilities in the checked dependencies", Style::new().fg(ACCENT).bold())
        };
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let middle = Rect { y: inner.y + inner.height / 2, height: 1.min(inner.height), ..inner };
        frame.render_widget(Paragraph::new(Line::from(message)).alignment(Alignment::Center), middle);
        return;
    }

    let header = Row::new(["", "", "package", "advisory", "fixed", "project"].map(Cell::from))
        .style(Style::new().fg(MUTED).bold());
    let rows: Vec<Row> = report
        .findings
        .iter()
        .map(|finding| {
            let severity = finding.advisory.severity;
            let dim = !finding.confirmed;
            let text = |s: String| {
                Span::styled(s, if dim { Style::new().fg(MUTED) } else { Style::new().fg(Color::White) })
            };
            let relative = finding.project.strip_prefix(&report.root).unwrap_or(&finding.project);
            let project = if relative.as_os_str().is_empty() { "." .to_string() } else { relative.display().to_string() };
            let marker = if finding.confirmed { "" } else { "≈ " };
            Row::new(vec![
                Cell::from(chip(severity.tag(), severity.color())),
                Cell::from(chip(finding.ecosystem.language().tag(), finding.ecosystem.language().color())),
                Cell::from(text(format!("{marker}{}@{}", finding.package, finding.version))),
                Cell::from(text(finding.advisory.display_id().to_string())),
                Cell::from(Span::styled(
                    finding.fixed_in.clone().unwrap_or_else(|| "—".into()),
                    Style::new().fg(if finding.fixed_in.is_some() { ACCENT } else { MUTED }),
                )),
                Cell::from(Span::styled(project, Style::new().fg(Color::Gray))),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(4),
            Constraint::Fill(2),
            Constraint::Length(20),
            Constraint::Length(12),
            Constraint::Fill(2),
        ],
    )
    .header(header)
    .block(block)
    .column_spacing(1)
    .row_highlight_style(Style::new().bg(if focused { SELECTION } else { Color::Reset }))
    .highlight_symbol(Span::styled(if focused { "▌" } else { " " }, Style::new().fg(ACCENT)));
    frame.render_stateful_widget(table, area, &mut app.vuln_state);
}

fn draw_projects(frame: &mut Frame, app: &mut App, filter: &str) {
    let full = frame.area();
    let width = full.width.saturating_sub(8).min(140);
    let height = full.height.saturating_sub(4);
    let area = modal(frame, width, height, "Projects", ACCENT);
    let [input, table_area] = Layout::vertical([Constraint::Length(2), Constraint::Fill(1)]).areas(area);
    let rows = app.project_rows(filter);
    let summary = format!("{} of {} projects", rows.len(), app.known.len());
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled("filter › ", Style::new().fg(ACCENT).bold()),
                Span::styled(filter.to_string(), Style::new().fg(Color::White)),
                Span::styled("█", Style::new().fg(ACCENT).add_modifier(Modifier::SLOW_BLINK)),
            ]),
            Line::from(Span::styled(
                format!("{summary} · type to filter · enter jump · del forget · esc close"),
                Style::new().fg(MUTED),
            )),
        ]),
        input,
    );
    let header = Row::new(["", "status", "project", "deps", "checked", "relics"].map(Cell::from))
        .style(Style::new().fg(MUTED).bold());
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|project| {
            let languages: Vec<Span> = project.languages.iter().map(|l| chip(l.tag(), l.color())).collect();
            let mut status = status_badge(project);
            if project.status == VulnStatus::Unscanned {
                status = vec![Span::styled("· not checked", Style::new().fg(MUTED))];
            }
            if project.note.is_some() {
                status.push(Span::styled(" ⚠", Style::new().fg(WARN)));
            }
            Row::new(vec![
                Cell::from(Line::from(languages)),
                Cell::from(Line::from(status)),
                Cell::from(Span::styled(project.path.display().to_string(), Style::new().fg(Color::White))),
                Cell::from(Span::styled(
                    if project.scanned_at.is_some() { format!("{} {}", project.dep_count, project.coverage.as_str()) } else { String::new() },
                    Style::new().fg(MUTED),
                )),
                Cell::from(Span::styled(
                    project.scanned_at.map(|t| format_timestamp(t).chars().take(10).collect::<String>()).unwrap_or_default(),
                    Style::new().fg(MUTED),
                )),
                Cell::from(Line::from(Span::styled(
                    project.relic_bytes.filter(|&b| b > 0).map(human_bytes).unwrap_or_default(),
                    Style::new().fg(DANGER),
                )).right_aligned()),
            ])
        })
        .collect();
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(9),
            Constraint::Length(20),
            Constraint::Fill(1),
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .column_spacing(1)
    .row_highlight_style(Style::new().bg(SELECTION))
    .highlight_symbol(Span::styled("▌", Style::new().fg(ACCENT)));
    frame.render_stateful_widget(table, table_area, &mut app.project_state);
}

fn draw_overview(frame: &mut Frame, area: Rect, app: &App) {
    let report = app.report.as_ref();
    let value = |f: &dyn Fn(&ScanReport) -> String| report.map_or_else(|| "—".to_string(), f);
    let tiles = [
        ("PROJECTS", value(&|r| human_count(r.project_count(None) as u64)), "found".to_string(), Color::White),
        (
            "DIRTY",
            value(&|r| human_count(r.dirty_count(None) as u64)),
            "with build output".to_string(),
            WARN,
        ),
        (
            "RELICS",
            value(&|r| human_count(r.relics.len() as u64)),
            report.map_or(String::new(), |r| format!("{} files", human_count(r.files()))),
            DANGER,
        ),
        (
            "RECLAIMABLE",
            value(&|r| human_bytes(r.selected_bytes())),
            report.map_or(String::new(), |r| format!("of {} total", human_bytes(r.bytes(None)))),
            ACCENT,
        ),
    ];
    let areas = Layout::horizontal([Constraint::Fill(1); 4]).split(area);
    for ((title, big, small, color), tile) in tiles.into_iter().zip(areas.iter()) {
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(FAINT))
            .title(Span::styled(format!(" {title} "), Style::new().fg(MUTED)));
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(big, Style::new().fg(color).bold())),
            Line::from(Span::styled(small, Style::new().fg(MUTED))),
        ];
        frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center).block(block), *tile);
    }
}

fn draw_breakdown(frame: &mut Frame, area: Rect, app: &App) {
    let block = panel("Breakdown", false);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(report) = &app.report else {
        let hint = vec![
            Line::from(""),
            Line::from(Span::styled("Rust target/  ·  .NET bin/ obj/  ·  Python venvs & caches  ·  JS node_modules", Style::new().fg(MUTED))),
            Line::from(""),
            Line::from(vec![
                Span::styled("Pick a folder, then ", Style::new().fg(MUTED)),
                chip("s", ACCENT),
                Span::styled(" scan  or  ", Style::new().fg(MUTED)),
                chip("c", DANGER),
                Span::styled(" clean", Style::new().fg(MUTED)),
            ]),
        ];
        frame.render_widget(Paragraph::new(hint).alignment(Alignment::Center), inner);
        return;
    };

    let total = report.bytes(None);
    let mut lines = Vec::new();
    let fixed = 4 + 12 + 9 + 11 + 11;
    let bar_width = inner.width.saturating_sub(fixed).max(4);
    for language in Language::ALL {
        let bytes = report.bytes(Some(language));
        let ratio = if total == 0 { 0.0 } else { bytes as f64 / total as f64 };
        let mut spans = vec![
            chip(language.tag(), language.color()),
            Span::styled(format!(" {:<11}", language.name()), Style::new().fg(language.color())),
            Span::styled(format!("{:>4} proj", report.project_count(Some(language))), Style::new().fg(Color::Gray)),
            Span::styled(format!("{:>4} dirty ", report.dirty_count(Some(language))), Style::new().fg(MUTED)),
        ];
        spans.extend(meter(bar_width, ratio, language.color()));
        spans.push(Span::styled(format!(" {:>10}", human_bytes(bytes)), Style::new().fg(Color::White).bold()));
        lines.push(Line::from(spans));
    }

    // Stacked composition bar, one segment per language.
    let width = inner.width as usize;
    let mut composition = Vec::new();
    if total == 0 {
        composition.push(Span::styled("▀".repeat(width), Style::new().fg(FAINT)));
    } else {
        let mut used = 0;
        let present: Vec<(Language, u64)> =
            Language::ALL.iter().map(|&l| (l, report.bytes(Some(l)))).filter(|&(_, b)| b > 0).collect();
        for (i, (language, bytes)) in present.iter().enumerate() {
            let cells = if i + 1 == present.len() {
                width - used
            } else {
                ((*bytes as f64 / total as f64) * width as f64).round() as usize
            };
            let cells = cells.min(width - used);
            used += cells;
            composition.push(Span::styled("▀".repeat(cells), Style::new().fg(language.color())));
        }
    }
    lines.push(Line::from(composition));

    let mut kinds = Vec::new();
    for (i, (kind, bytes, count)) in report.kind_breakdown().into_iter().enumerate() {
        if i > 0 {
            kinds.push(Span::styled("  ·  ", Style::new().fg(FAINT)));
        }
        kinds.push(Span::styled(format!("{kind} "), Style::new().fg(Color::White)));
        kinds.push(Span::styled(format!("{count}× {}", human_bytes(bytes)), Style::new().fg(MUTED)));
    }
    lines.push(Line::from(kinds));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_relics(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Focus::List && app.mode == Mode::Normal;
    let mut block = panel("Relics", focused);
    let Some(report) = &app.report else {
        frame.render_widget(block, area);
        return;
    };

    let title = format!(
        " {} found · {} marked · {} ",
        report.relics.len(),
        report.selected_count(),
        human_bytes(report.selected_bytes())
    );
    block = block.title(Line::from(Span::styled(title, Style::new().fg(MUTED))).right_aligned());
    if let Some(job) = &app.scan {
        let current = job.current.display().to_string();
        block = block.title_bottom(Span::styled(format!(" {} {current} ", spinner(app)), Style::new().fg(WARN)));
    } else {
        block = block.title_bottom(Span::styled(
            format!(" {} in {} ", report.root.display(), human_duration(report.elapsed())),
            Style::new().fg(FAINT),
        ));
    }

    if report.relics.is_empty() {
        let message = if report.running() {
            Span::styled("searching for build output…", Style::new().fg(MUTED))
        } else {
            Span::styled("✨ Spotless. No build relics below this folder.", Style::new().fg(ACCENT).bold())
        };
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let middle = Rect { y: inner.y + inner.height / 2, height: 1.min(inner.height), ..inner };
        frame.render_widget(Paragraph::new(Line::from(message)).alignment(Alignment::Center), middle);
        return;
    }

    let header = Row::new([
        Cell::from(""),
        Cell::from(""),
        Cell::from(Line::from("size").right_aligned()),
        Cell::from(Line::from("files").right_aligned()),
        Cell::from("location"),
    ])
    .style(Style::new().fg(MUTED).bold());
    let rows: Vec<Row> = report
        .relics
        .iter()
        .map(|relic| {
            let check = if relic.selected {
                Span::styled("■", Style::new().fg(ACCENT))
            } else {
                Span::styled("□", Style::new().fg(MUTED))
            };
            let relative = relic.path.strip_prefix(&report.root).unwrap_or(&relic.path);
            let shown = if relative.as_os_str().is_empty() { relic.path.as_path() } else { relative };
            let mut location = vec![Span::styled(
                shown.display().to_string(),
                if relic.selected { Style::new().fg(Color::White) } else { Style::new().fg(MUTED) },
            )];
            if let Some(error) = &relic.error {
                location.push(Span::styled(format!("  ✖ {error}"), Style::new().fg(DANGER)));
            }
            let (size, files) = if relic.measured {
                (human_bytes(relic.bytes), human_count(relic.files))
            } else {
                ("…".to_string(), "…".to_string())
            };
            let size_style = if relic.selected { Style::new().fg(Color::White).bold() } else { Style::new().fg(MUTED) };
            Row::new(vec![
                Cell::from(check),
                Cell::from(chip(relic.language.tag(), relic.language.color())),
                Cell::from(Line::from(Span::styled(size, size_style)).right_aligned()),
                Cell::from(Line::from(Span::styled(files, Style::new().fg(MUTED))).right_aligned()),
                Cell::from(Line::from(location)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [Constraint::Length(1), Constraint::Length(4), Constraint::Length(10), Constraint::Length(9), Constraint::Fill(1)],
    )
    .header(header)
    .block(block)
    .column_spacing(1)
    .row_highlight_style(Style::new().bg(if focused { SELECTION } else { Color::Reset }))
    .highlight_symbol(Span::styled(if focused { "▌" } else { " " }, Style::new().fg(ACCENT)));
    frame.render_stateful_widget(table, area, &mut app.relic_state);
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let hints: &[(&str, &str)] = match (&app.mode, app.focus) {
        _ if app.clean.is_some() => &[("esc", "stop")],
        (Mode::GoTo(_), _) => &[("tab", "complete"), ("enter", "jump"), ("esc", "cancel")],
        (Mode::Confirm, _) => &[("y", "delete"), ("n", "cancel")],
        (Mode::Help, _) => &[("any key", "close")],
        (Mode::Projects(_), _) => &[("type", "filter"), ("⏎", "jump"), ("del", "forget"), ("esc", "close")],
        (Mode::Normal, Focus::Tree) => &[
            ("↑↓", "move"),
            ("/", "go to"),
            ("s", "scan"),
            ("c", "clean"),
            ("v", "vulns"),
            ("b", "panel"),
            ("p", "projects"),
            ("tab", "list"),
        ],
        (Mode::Normal, Focus::List) if app.panel == Panel::Vulns => {
            &[("↑↓", "move"), ("⏎", "show project"), ("x", "fix plan"), ("b", "relics"), ("tab", "tree")]
        }
        (Mode::Normal, Focus::List) => {
            &[("↑↓", "move"), ("space", "mark"), ("a", "all"), ("⏎", "show"), ("c", "clean"), ("tab", "tree")]
        }
    };
    let mut spans = vec![Span::raw(" ")];
    if app.scan.is_some() || app.vuln_job.is_some() {
        spans.push(Span::styled("esc", Style::new().fg(WARN).bold()));
        spans.push(Span::styled(" cancel scan  ", Style::new().fg(MUTED)));
    }
    for (key, what) in hints {
        spans.push(Span::styled(*key, Style::new().fg(ACCENT).bold()));
        spans.push(Span::styled(format!(" {what}  "), Style::new().fg(MUTED)));
    }
    let hints = Line::from(spans);

    let banner = app.banner.as_ref().filter(|(_, _, at)| at.elapsed() < Duration::from_secs(8)).map(|(text, tone, _)| {
        let color = match tone {
            Tone::Info => Color::Gray,
            Tone::Good => ACCENT,
            Tone::Warn => WARN,
        };
        Line::from(Span::styled(format!("{text} "), Style::new().fg(color).bold()))
    });
    let banner_width = banner.as_ref().map_or(0, |b| b.width() as u16).min(area.width / 2 + 10);
    let [left, right] = Layout::horizontal([Constraint::Fill(1), Constraint::Length(banner_width)]).areas(area);
    frame.render_widget(Paragraph::new(hints), left);
    if let Some(banner) = banner {
        frame.render_widget(Paragraph::new(banner).alignment(Alignment::Right), right);
    }
}

fn modal(frame: &mut Frame, width: u16, height: u16, title: &str, color: Color) -> Rect {
    let area = centered(frame.area(), width, height);
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Thick)
        .border_style(Style::new().fg(color))
        .title(Span::styled(format!(" {title} "), Style::new().fg(color).bold()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    Rect { x: inner.x + 1, width: inner.width.saturating_sub(2), ..inner }
}

fn draw_confirm(frame: &mut Frame, app: &App) {
    let Some(report) = &app.report else { return };
    let by_language = report.selected_by_language();
    let area = modal(frame, 66, 11 + by_language.len() as u16, "Clean build relics?", DANGER);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("in  ", Style::new().fg(MUTED)),
            Span::styled(report.root.display().to_string(), Style::new().fg(Color::White).bold()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            format!("{} relics across {} projects", report.selected_count(), report.selected_projects()),
            Style::new().fg(Color::Gray),
        )),
    ];
    for (language, count, bytes) in by_language {
        lines.push(Line::from(vec![
            Span::raw("  "),
            chip(language.tag(), language.color()),
            Span::styled(format!(" {:<12}", language.name()), Style::new().fg(language.color())),
            Span::styled(format!("{count:>4} dirs  "), Style::new().fg(MUTED)),
            Span::styled(format!("{:>10}", human_bytes(bytes)), Style::new().fg(Color::White)),
        ]));
    }
    lines.extend([
        Line::from(""),
        Line::from(vec![
            Span::styled(human_bytes(report.selected_bytes()), Style::new().fg(DANGER).bold()),
            Span::styled(" will be permanently deleted (no recycle bin).", Style::new().fg(Color::Gray)),
        ]),
        Line::from(""),
        Line::from(vec![
            chip("y", DANGER),
            Span::styled(" delete      ", Style::new().fg(Color::Gray)),
            chip("n", MUTED),
            Span::styled(" cancel", Style::new().fg(Color::Gray)),
        ])
        .centered(),
    ]);
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_cleaning(frame: &mut Frame, app: &App) {
    let Some(job) = &app.clean else { return };
    let area = modal(frame, 72, 9, &format!("{} Cleaning", spinner(app)), DANGER);
    let [counts, gauge, _, current] = Layout::vertical([Constraint::Length(1); 4]).areas(area);

    let counts_line = Line::from(vec![
        Span::styled(format!("{}/{}", job.done, job.total), Style::new().fg(Color::White).bold()),
        Span::styled(" relics  ·  ", Style::new().fg(MUTED)),
        Span::styled(human_bytes(job.freed), Style::new().fg(ACCENT).bold()),
        Span::styled(" freed", Style::new().fg(MUTED)),
        if job.failed > 0 {
            Span::styled(format!("  ·  {} failed", job.failed), Style::new().fg(DANGER))
        } else {
            Span::raw("")
        },
    ]);
    frame.render_widget(Paragraph::new(counts_line), counts);
    frame.render_widget(
        Gauge::default()
            .ratio(job.ratio())
            .label(format!("{} / {}", human_bytes(job.done_bytes), human_bytes(job.total_bytes)))
            .gauge_style(Style::new().fg(DANGER).bg(FAINT))
            .use_unicode(true),
        gauge,
    );
    frame.render_widget(
        Paragraph::new(Span::styled(job.current.display().to_string(), Style::new().fg(MUTED))),
        current,
    );
}

fn draw_goto(frame: &mut Frame, input: &str) {
    let area = modal(frame, 80, 5, "Go to folder", ACCENT);
    let lines = vec![
        Line::from(vec![
            Span::styled("› ", Style::new().fg(ACCENT).bold()),
            Span::styled(input.to_string(), Style::new().fg(Color::White)),
            Span::styled("█", Style::new().fg(ACCENT).add_modifier(Modifier::SLOW_BLINK)),
        ]),
        Line::from(Span::styled("~ and C:\\ style paths work · tab completes · enter jumps", Style::new().fg(MUTED))),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn draw_help(frame: &mut Frame) {
    let sections: [(&str, &[(&str, &str)]); 4] = [
        (
            "Explorer",
            &[
                ("↑ ↓  j k", "move"),
                ("→  l  enter", "expand / step in"),
                ("←  h", "collapse / parent"),
                ("backspace", "jump to parent"),
                ("pgup pgdn home end", "page"),
                ("/  g", "go to a path (tab completes)"),
                (".", "toggle hidden folders"),
                ("r", "reload from disk"),
            ],
        ),
        (
            "Scan & clean",
            &[
                ("s", "scan selected folder recursively"),
                ("c", "clean selected folder (scans first)"),
                ("tab", "switch to relic list"),
                ("space", "mark / unmark relic"),
                ("a", "mark all / none"),
                ("enter", "show relic in explorer"),
                ("esc", "cancel scan / stop clean"),
            ],
        ),
        (
            "Dependencies",
            &[
                ("v", "check dependencies of every project below"),
                ("V", "same, ignoring the 24 h cache"),
                ("b", "switch relics / vulnerabilities panel"),
                ("x", "export FIX_PLAN.md for the shown scan"),
                ("p", "project map: filter, jump, forget"),
                ("", "writes one VULNERABILITIES.md into the scanned folder"),
            ],
        ),
        (
            "What counts as a relic",
            &[
                ("target/", "next to Cargo.toml, with cargo markers"),
                ("bin/ obj/", "next to a .csproj / .fsproj / .vbproj"),
                ("venv", "dir with pyvenv.cfg in a Python project"),
                ("caches", "__pycache__ .pytest_cache .mypy_cache …"),
                ("node_modules/", "next to a package.json"),
                ("JS caches", ".next .nuxt .svelte-kit .turbo .parcel-cache …"),
            ],
        ),
    ];
    let height = sections.iter().map(|(_, rows)| rows.len() as u16 + 2).sum::<u16>() + 2;
    let area = modal(frame, 64, height, "Keys", ACCENT);
    let mut lines = Vec::new();
    for (title, rows) in sections {
        lines.push(Line::from(Span::styled(title, Style::new().fg(ACCENT).bold())));
        for (key, what) in rows {
            lines.push(Line::from(vec![
                Span::styled(format!("  {key:<20}"), Style::new().fg(Color::White)),
                Span::styled(*what, Style::new().fg(MUTED)),
            ]));
        }
        lines.push(Line::from(""));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use ratatui::{Terminal, backend::TestBackend};

    use super::*;

    fn touch(root: &Path, relative: &str, bytes: usize) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    fn fixture(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("devclean-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // real relics
        touch(&root, "rust_app/Cargo.toml", 10);
        touch(&root, "rust_app/target/CACHEDIR.TAG", 10);
        touch(&root, "rust_app/target/debug/app.exe", 4000);
        touch(&root, "dotnet/Api/Api.csproj", 10);
        touch(&root, "dotnet/Api/bin/Debug/Api.dll", 3000);
        touch(&root, "dotnet/Api/obj/project.assets.json", 500);
        touch(&root, "py_app/pyproject.toml", 10);
        touch(&root, "py_app/.venv/pyvenv.cfg", 10);
        touch(&root, "py_app/.venv/Lib/site-packages/big.py", 2000);
        touch(&root, "py_app/pkg/mod.py", 10);
        touch(&root, "py_app/pkg/__pycache__/mod.cpython-312.pyc", 100);
        touch(&root, "scripts/main.py", 10);
        touch(&root, "scripts/venv/pyvenv.cfg", 10);
        touch(&root, "web/package.json", 10);
        touch(&root, "web/node_modules/react/index.js", 6000);
        touch(&root, "web/node_modules/react/package.json", 10);
        touch(&root, "web/.next/cache/x", 50);
        touch(&root, "web/packages/ui/package.json", 10);
        touch(&root, "web/packages/ui/node_modules/lib.js", 20);
        // look-alikes that must survive
        touch(&root, "no_manifest/target/debug/keep.txt", 10);
        touch(&root, "rust_no_markers/Cargo.toml", 10);
        touch(&root, "rust_no_markers/target/keep.txt", 10);
        touch(&root, "not_dotnet/bin/tool.sh", 10);
        touch(&root, "loose/node_modules/keep.js", 10);
        touch(&root, "stray_env/pyvenv.cfg", 10);
        touch(&root, "stray_env/inner/Cargo.toml", 10);
        touch(&root, "stray_env/inner/target/CACHEDIR.TAG", 10);
        touch(&root, "rust_app/.git/target/CACHEDIR.TAG", 10);
        root
    }

    fn run_scan(root: &Path) -> ScanReport {
        let (tx, rx) = mpsc::channel();
        let (dirs, cancelled) = scan(root, &[], &AtomicBool::new(false), &tx);
        drop(tx);
        let mut report = ScanReport::new(root.to_path_buf());
        report.dirs_scanned = dirs;
        for event in rx {
            match event {
                ScanEvent::Project { path, languages } => report.projects.push((path, languages)),
                ScanEvent::Relic(relic) => report.insert_relic(relic),
                ScanEvent::Measured { path, bytes, files } => report.apply_measure(&path, bytes, files),
                _ => {}
            }
        }
        report.finish(cancelled);
        report
    }

    #[test]
    fn finds_only_real_relics() {
        let root = fixture("finds");
        let report = run_scan(&root);
        let mut found: Vec<String> = report
            .relics
            .iter()
            .map(|r| r.path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                "dotnet/Api/bin",
                "dotnet/Api/obj",
                "py_app/.venv",
                "py_app/pkg/__pycache__",
                "rust_app/target",
                "scripts/venv",
                "web/.next",
                "web/node_modules",
                "web/packages/ui/node_modules"
            ]
        );
        assert_eq!(report.bytes(Some(Language::Rust)), 4010);
        assert_eq!(report.bytes(Some(Language::DotNet)), 3500);
        assert_eq!(report.relics[0].kind, "node_modules");
        // scripts/ has no manifest but owns a venv, so it counts as a project
        assert_eq!(report.project_count(Some(Language::Python)), 2);
        assert_eq!(report.project_count(Some(Language::Node)), 2);
        assert_eq!(report.bytes(Some(Language::Node)), 6080);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn selecting_a_relic_directly_scans_just_that() {
        let root = fixture("direct");
        let report = run_scan(&root.join("rust_app").join("target"));
        assert_eq!(report.relics.len(), 1);
        assert_eq!(report.relics[0].project, root.join("rust_app"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clean_removes_relics_and_keeps_projects() {
        let root = fixture("clean");
        let report = run_scan(&root);
        let targets = report.relics.iter().map(|r| (r.path.clone(), r.bytes)).collect();
        let (tx, rx) = mpsc::channel();
        spawn_clean(targets, Arc::new(AtomicBool::new(false)), tx);
        let removed = rx.iter().filter(|e| matches!(e, CleanEvent::Removed { .. })).count();
        assert_eq!(removed, 9);
        assert!(!root.join("rust_app/target").exists());
        assert!(root.join("rust_app/Cargo.toml").exists());
        assert!(root.join("py_app/pkg/mod.py").exists());
        assert!(root.join("no_manifest/target/debug/keep.txt").exists());
        assert!(root.join("loose/node_modules/keep.js").exists());
        assert!(root.join("web/package.json").exists());
        assert!(root.join("stray_env/inner/target").exists());
        assert!(run_scan(&root).relics.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn formatting() {
        assert_eq!(human_count(1_234_567), "1,234,567");
        assert_eq!(human_count(999), "999");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(500 * 1024 * 1024 * 1024), "500 GiB");
    }

    #[test]
    fn path_input_is_normalised() {
        let resolved = resolve_input_path("./a/../b");
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("b"));
        assert!(!resolved.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)));
    }

    // ------------------------------------------------------------ dependency scanning

    fn names(deps: &[Dependency]) -> Vec<String> {
        let mut out: Vec<String> = deps
            .iter()
            .map(|d| format!("{}@{}{}{}", d.name, d.version, if d.direct { "*" } else { "" }, match d.spec {
                SpecKind::Exact => "",
                SpecKind::RangeFloor => "~",
                SpecKind::Unchecked => "?",
            }))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn requirement_classification() {
        use SpecKind::*;
        let c = |e, r: &str| classify_requirement(e, r);
        assert_eq!(c(Ecosystem::CratesIo, "1.2"), (RangeFloor, "1.2.0".into()));
        assert_eq!(c(Ecosystem::CratesIo, "=1.2.3"), (Exact, "1.2.3".into()));
        assert_eq!(c(Ecosystem::CratesIo, ">=0.4, <0.6"), (RangeFloor, "0.4.0".into()));
        assert_eq!(c(Ecosystem::CratesIo, "*").0, Unchecked);
        assert_eq!(c(Ecosystem::Npm, "^4.17.1"), (RangeFloor, "4.17.1".into()));
        assert_eq!(c(Ecosystem::Npm, "4.17.15"), (Exact, "4.17.15".into()));
        assert_eq!(c(Ecosystem::Npm, "~1.2"), (RangeFloor, "1.2.0".into()));
        assert_eq!(c(Ecosystem::Npm, "1.x || 2.x"), (RangeFloor, "1.0.0".into()));
        assert_eq!(c(Ecosystem::Npm, "github:user/repo").0, Unchecked);
        assert_eq!(c(Ecosystem::Npm, "workspace:*").0, Unchecked);
        assert_eq!(c(Ecosystem::PyPI, "==2.19.0"), (Exact, "2.19.0".into()));
        assert_eq!(c(Ecosystem::PyPI, ">=2.0,<3"), (RangeFloor, "2.0".into()));
        assert_eq!(c(Ecosystem::PyPI, "~=1.4.2"), (RangeFloor, "1.4.2".into()));
        assert_eq!(c(Ecosystem::PyPI, "^1.2"), (RangeFloor, "1.2".into()));
        assert_eq!(c(Ecosystem::PyPI, "<3").0, Unchecked);
        assert_eq!(c(Ecosystem::NuGet, "13.0.1"), (Exact, "13.0.1".into()));
        assert_eq!(c(Ecosystem::NuGet, "[13.0.1]"), (Exact, "13.0.1".into()));
        assert_eq!(c(Ecosystem::NuGet, "[1.0,2.0)"), (RangeFloor, "1.0".into()));
        assert_eq!(c(Ecosystem::NuGet, "6.*"), (RangeFloor, "6".into()));
        assert_eq!(c(Ecosystem::NuGet, "$(Ver)").0, Unchecked);
        assert_eq!(normalize_pypi("Django_REST.framework"), "django-rest-framework");
    }

    #[test]
    fn cargo_lock_and_manifest() {
        let lock = r#"
version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]
[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "itoa"
version = "1.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "forked"
version = "0.3.0"
source = "git+https://example.com/forked#abc"
"#;
        let direct: HashSet<&str> = ["serde"].into();
        let deps = parse_cargo_lock(lock, &direct, "Cargo.lock").unwrap();
        assert_eq!(names(&deps), ["forked@?", "itoa@1.0.11", "serde@1.0.200*"]);

        let manifest: toml::Table = toml::from_str(
            r#"
[dependencies]
serde = "1.0"
tokio = { version = "=1.38.0", features = ["full"] }
local = { path = "../local" }
renamed = { package = "real-name", version = "0.2" }
[target.'cfg(windows)'.dependencies]
winapi = "0.3"
"#,
        )
        .unwrap();
        let deps = cargo_manifest_deps(&manifest, "Cargo.toml");
        assert_eq!(names(&deps), ["local@*?", "real-name@0.2.0*~", "serde@1.0.0*~", "tokio@1.38.0*", "winapi@0.3.0*~"]);
    }

    #[test]
    fn node_lockfiles() {
        let direct: HashSet<&str> = ["lodash", "@types/node"].into();
        let npm = r#"{"lockfileVersion": 3, "packages": {
            "": {"name": "web", "dependencies": {"lodash": "^4.17.0"}},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/@types/node": {"version": "20.1.0", "dev": true},
            "node_modules/a/node_modules/lodash": {"version": "4.17.21"},
            "node_modules/ui": {"resolved": "packages/ui", "link": true},
            "packages/ui": {"version": "1.0.0"}
        }}"#;
        let deps = parse_package_lock(npm, &direct, "package-lock.json").unwrap();
        assert_eq!(names(&deps), ["@types/node@20.1.0*", "lodash@4.17.15*", "lodash@4.17.21"]);

        let pnpm9 = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n\npackages:\n\n  lodash@4.17.15:\n    resolution: {integrity: x}\n\n  '@types/node@20.1.0':\n    resolution: {integrity: y}\n\n  react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: z}\n\nsnapshots:\n\n  lodash@4.17.15: {}\n";
        assert_eq!(
            names(&parse_pnpm_lock(pnpm9, &direct, "pnpm-lock.yaml")),
            ["@types/node@20.1.0*", "lodash@4.17.15*", "react-dom@18.2.0"]
        );
        let pnpm5 = "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.15:\n    resolution: {integrity: x}\n  /@babel/core/7.20.0_react@18.2.0:\n    dev: true\n";
        assert_eq!(names(&parse_pnpm_lock(pnpm5, &direct, "pnpm-lock.yaml")), ["@babel/core@7.20.0", "lodash@4.17.15*"]);

        let yarn1 = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n  resolved \"https://x\"\n\nlodash@^4.17.0:\n  version \"4.17.15\"\n";
        assert_eq!(names(&parse_yarn_lock(yarn1, &direct, "yarn.lock")), ["@babel/core@7.2.0", "lodash@4.17.15*"]);
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.15\n  resolution: \"lodash@npm:4.17.15\"\n\n\"web@workspace:.\":\n  version: 0.0.0-use.local\n";
        assert_eq!(names(&parse_yarn_lock(berry, &direct, "yarn.lock")), ["lodash@4.17.15*"]);

        let manifest: serde_json::Value = serde_json::from_str(
            r#"{"dependencies": {"lodash": "4.17.15", "react": "^18.2.0", "alias": "npm:left-pad@1.3.0", "local": "file:../x"}}"#,
        )
        .unwrap();
        assert_eq!(
            names(&package_json_deps(&manifest, "package.json")),
            ["left-pad@1.3.0*", "local@*?", "lodash@4.17.15*", "react@18.2.0*~"]
        );
    }

    #[test]
    fn python_sources() {
        let direct: HashSet<String> = ["requests".to_string()].into();
        let uv: toml::Table = toml::from_str(
            r#"
version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "Requests"
version = "2.19.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "urllib3"
version = "1.23"
source = { registry = "https://pypi.org/simple" }
"#,
        )
        .unwrap();
        assert_eq!(names(&python_toml_lock(&uv, &direct, "uv.lock")), ["requests@2.19.0*", "urllib3@1.23"]);

        let pipfile: serde_json::Value = serde_json::from_str(
            r#"{"default": {"requests": {"version": "==2.19.0"}, "mylib": {"git": "https://x"}}, "develop": {"pytest": {"version": "==7.0.0"}}}"#,
        )
        .unwrap();
        assert_eq!(names(&pipfile_lock(&pipfile, &direct)), ["mylib@?", "pytest@7.0.0", "requests@2.19.0*"]);

        let requirements = "# pinned\nrequests==2.19.0 \\\n    --hash=sha256:abc\nDjango>=3.2,<4  # web\n-r other.txt\nflask\nmylib @ https://x/y.whl\nuvicorn[standard]==0.20.0 ; python_version > '3.8'\n";
        assert_eq!(
            names(&parse_requirements(requirements, "requirements.txt")),
            ["django@3.2*~", "flask@*?", "mylib@*?", "requests@2.19.0*", "uvicorn@0.20.0*"]
        );

        let pyproject: toml::Table = toml::from_str(
            r#"
[project]
dependencies = ["httpx>=0.24", "pydantic==2.5.0"]
[project.optional-dependencies]
dev = ["pytest~=7.4"]
[tool.poetry.dependencies]
python = "^3.11"
fastapi = "^0.110.0"
"#,
        )
        .unwrap();
        assert_eq!(
            names(&pyproject_deps(&pyproject)),
            ["fastapi@0.110.0*~", "httpx@0.24*~", "pydantic@2.5.0*", "pytest@7.4*~"]
        );
    }

    #[test]
    fn dotnet_sources() {
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
    <PackageReference Include="Serilog">
      <Version>2.10.0</Version>
    </PackageReference>
    <PackageReference Include="Central.Pkg" />
    <PackageReferenceX Include="Nope" Version="1.0.0" />
  </ItemGroup>
</Project>"#;
        assert_eq!(
            msbuild_items(csproj, "PackageReference"),
            [
                ("Newtonsoft.Json".to_string(), Some("12.0.1".to_string())),
                ("Serilog".to_string(), Some("2.10.0".to_string())),
                ("Central.Pkg".to_string(), None),
            ]
        );

        let lock: serde_json::Value = serde_json::from_str(
            r#"{"version": 1, "dependencies": {"net8.0": {
                "Newtonsoft.Json": {"type": "Direct", "requested": "[12.0.1, )", "resolved": "12.0.1"},
                "System.Buffers": {"type": "Transitive", "resolved": "4.5.1"},
                "MyLib": {"type": "Project"}
            }}}"#,
        )
        .unwrap();
        assert_eq!(names(&nuget_packages_lock(&lock)), ["Newtonsoft.Json@12.0.1*", "System.Buffers@4.5.1"]);

        let assets: serde_json::Value = serde_json::from_str(
            r#"{"libraries": {"Newtonsoft.Json/12.0.1": {"type": "package"}, "MyLib/1.0.0": {"type": "project"}},
                "project": {"frameworks": {"net8.0": {"dependencies": {"Newtonsoft.Json": {"version": "[12.0.1, )"}}}}}}"#,
        )
        .unwrap();
        assert_eq!(names(&nuget_assets(&assets, &HashSet::new(), "obj/project.assets.json")), ["Newtonsoft.Json@12.0.1*"]);
    }

    #[test]
    fn central_package_versions_fill_in_missing_versions() {
        let root = std::env::temp_dir().join(format!("devclean-cpm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        touch(&root, "src/Api/Api.csproj", 0);
        fs::write(root.join("src/Api/Api.csproj"), r#"<Project><ItemGroup><PackageReference Include="Serilog" /></ItemGroup></Project>"#).unwrap();
        fs::write(root.join("Directory.Packages.props"), r#"<Project><ItemGroup><PackageVersion Include="Serilog" Version="2.10.0" /></ItemGroup></Project>"#).unwrap();
        let (deps, exact, sources) = dotnet_dependencies(&root.join("src/Api")).unwrap();
        assert_eq!(names(&deps), ["Serilog@2.10.0*"]);
        assert!(!exact);
        assert_eq!(sources, ["Api.csproj"]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn versions_and_cvss() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("4.17.15", "4.17.19"), Less);
        assert_eq!(compare_versions("1.10.0", "1.9.9"), Greater);
        assert_eq!(compare_versions("2.0.0-beta.1", "2.0.0"), Less);
        assert_eq!(compare_versions("1.0", "1.0.0"), Less);
        assert_eq!(compare_versions("v1.2.3", "1.2.3"), Equal);
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss3_base_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N"), None);
        assert_eq!(format_timestamp(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_timestamp(1_795_000_000), "2026-11-18 11:06 UTC");
    }

    const LODASH_VULN: &str = r#"{
        "id": "GHSA-p6mc-m468-83gw", "aliases": ["CVE-2020-8203"], "summary": "Prototype Pollution in lodash",
        "details": "Versions of lodash prior to 4.17.19 are vulnerable to Prototype Pollution.",
        "modified": "2024-01-01T00:00:00Z", "published": "2020-07-15T19:15:48Z",
        "database_specific": {"severity": "HIGH"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "3.7.0"}, {"fixed": "4.17.19"}]}]}],
        "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8203"}]
    }"#;

    #[test]
    fn osv_records() {
        let (advisory, affected) = parse_osv_vuln(LODASH_VULN).unwrap();
        assert_eq!(advisory.id, "GHSA-p6mc-m468-83gw");
        assert_eq!(advisory.display_id(), "CVE-2020-8203");
        assert_eq!(advisory.severity, Severity::High);
        assert_eq!(advisory.score, Some(7.4));
        assert!(!advisory.withdrawn);
        assert_eq!(osv_fixed_for(&affected, Ecosystem::Npm, "lodash", "4.17.15").as_deref(), Some("4.17.19"));
        assert_eq!(osv_fixed_for(&affected, Ecosystem::Npm, "lodash", "4.17.21"), None);
        assert_eq!(osv_fixed_for(&affected, Ecosystem::PyPI, "lodash", "4.17.15"), None);

        // No label: severity comes from the CVSS vector.
        let unlabelled = LODASH_VULN.replace(r#""database_specific": {"severity": "HIGH"},"#, "");
        assert_eq!(parse_osv_vuln(&unlabelled).unwrap().0.severity, Severity::High);
        let withdrawn = LODASH_VULN.replace(r#""modified""#, r#""withdrawn": "2024-02-01T00:00:00Z", "modified""#);
        assert!(parse_osv_vuln(&withdrawn).unwrap().0.withdrawn);
    }

    #[test]
    fn store_round_trip() {
        let mut store = Store::open_in_memory().unwrap();
        let (advisory, affected) = parse_osv_vuln(LODASH_VULN).unwrap();
        store.save_advisory(&advisory, &affected, 100).unwrap();
        store
            .record_check(Ecosystem::Npm, "lodash", "4.17.15", &[(advisory.id.clone(), Some("4.17.19".into()))], 100)
            .unwrap();
        assert!(store.checked_since(Ecosystem::Npm, "lodash", "4.17.15", 50).unwrap());
        assert!(!store.checked_since(Ecosystem::Npm, "lodash", "4.17.15", 150).unwrap());
        assert!(!store.checked_since(Ecosystem::Npm, "lodash", "4.17.21", 0).unwrap());

        let project = PathBuf::from("/work/web");
        let deps = vec![
            exact(Ecosystem::Npm, "lodash", "4.17.15", true, "package-lock.json"),
            exact(Ecosystem::Npm, "lodash", "4.17.15", false, "package-lock.json"),
            unchecked(Ecosystem::Npm, "local", "file:../x", true, "package.json"),
        ];
        store.replace_project_deps(&project, &deps).unwrap();
        let findings = store.project_findings(&project).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].confirmed && findings[0].direct);
        assert_eq!(findings[0].fixed_in.as_deref(), Some("4.17.19"));
        assert_eq!(findings[0].advisory, advisory);

        let mut status = ProjectStatus::unscanned(project.clone(), vec![Language::Node]);
        status.status = VulnStatus::Vulnerable;
        status.max_severity = Some(Severity::High);
        status.scanned_at = Some(100);
        store.save_status(&status, 100).unwrap();
        store.record_relics(&[(project.clone(), vec![], 4096)], 120).unwrap();
        let projects = store.projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].status, VulnStatus::Vulnerable);
        assert_eq!(projects[0].languages, [Language::Node]);
        assert_eq!(projects[0].relic_bytes, Some(4096));
        assert_eq!(projects[0].max_severity, Some(Severity::High));

        store.set_state_paths("expanded", &[PathBuf::from("C:\\a"), PathBuf::from("C:\\a\\b")]).unwrap();
        assert_eq!(store.state_paths("expanded"), [PathBuf::from("C:\\a"), PathBuf::from("C:\\a\\b")]);
        store.forget_project(&project).unwrap();
        assert!(store.projects().unwrap().is_empty());
    }

    /// Two projects sharing lodash, scanned with a fake OSV: the shared package is looked up once,
    /// reports are written, and a second scan is served from the cache.
    #[test]
    fn vuln_scan_end_to_end() {
        use std::sync::Mutex;
        let root = std::env::temp_dir().join(format!("devclean-vuln-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        touch(&root, "web/package.json", 0);
        fs::write(root.join("web/package.json"), r#"{"dependencies": {"lodash": "^4.17.0"}}"#).unwrap();
        fs::write(
            root.join("web/package-lock.json"),
            r#"{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}}"#,
        )
        .unwrap();
        touch(&root, "admin/package.json", 0);
        fs::write(root.join("admin/package.json"), r#"{"dependencies": {"lodash": "4.17.15", "left-pad": "^1.3.0"}}"#)
            .unwrap();
        touch(&root, "api/requirements.txt", 0);
        fs::write(root.join("api/requirements.txt"), "requests==2.31.0\n").unwrap();
        touch(&root, "legacy/setup.py", 0);
        fs::write(root.join("legacy/VULNERABILITIES.md"), "# hand-written\n").unwrap();
        // Left behind by an earlier per-project scan: removed now that the report lives in the root.
        fs::write(root.join("api/VULNERABILITIES.md"), format!("{REPORT_MARKER}: old -->\n")).unwrap();

        let queried: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let query = |packages: &[(Ecosystem, String, String)]| -> Result<Vec<Vec<String>>, String> {
            queried.lock().unwrap().extend(packages.iter().map(|(_, n, v)| format!("{n}@{v}")));
            Ok(packages
                .iter()
                .map(|(_, name, _)| if name == "lodash" { vec!["GHSA-p6mc-m468-83gw".to_string()] } else { vec![] })
                .collect())
        };
        let fetch = |_: &str| -> Result<String, String> { Ok(LODASH_VULN.to_string()) };

        let mut store = Store::open_in_memory().unwrap();
        let (tx, rx) = mpsc::channel();
        let error = vuln_scan(&root, &[], &mut store, false, &AtomicBool::new(false), &tx, &query, &fetch);
        assert_eq!(error, None);
        let mut statuses: HashMap<String, ProjectStatus> = HashMap::new();
        for event in rx.try_iter() {
            if let VulnEvent::ProjectDone(status, _) = event {
                statuses.insert(status.path.file_name().unwrap().to_string_lossy().into_owned(), status);
            }
        }
        let mut seen = queried.lock().unwrap().clone();
        seen.sort();
        assert_eq!(seen, ["left-pad@1.3.0", "lodash@4.17.15", "requests@2.31.0"]);

        assert_eq!(statuses["web"].status, VulnStatus::Vulnerable);
        assert_eq!(statuses["web"].coverage, Coverage::Exact);
        assert_eq!(statuses["admin"].status, VulnStatus::Vulnerable);
        assert_eq!(statuses["admin"].coverage, Coverage::Partial);
        assert_eq!(statuses["api"].status, VulnStatus::Safe);
        assert_eq!(statuses["legacy"].status, VulnStatus::Incomplete);
        assert!(statuses["legacy"].note.as_deref().unwrap().contains("no readable"));

        // One report in the root, naming the file each finding came from.
        let report = fs::read_to_string(root.join(REPORT_FILE)).unwrap();
        assert!(report.starts_with(REPORT_MARKER));
        assert!(report.contains("CVE-2020-8203") && report.contains("npm install lodash@4.17.19"));
        let web_lock = Path::new("web").join("package-lock.json").display().to_string();
        let admin_manifest = Path::new("admin").join("package.json").display().to_string();
        assert!(report.contains(&format!("`{web_lock}` (lockfile, direct)")), "{report}");
        assert!(report.contains(&format!("`{admin_manifest}` (manifest, direct)")), "{report}");
        // lodash 4.17.15 in both projects is one entry with two sources.
        assert_eq!(report.matches("#### `lodash` 4.17.15").count(), 1, "{report}");
        for project in ["web", "admin", "api"] {
            assert!(!root.join(project).join(REPORT_FILE).exists(), "{project} still has a report");
        }
        assert_eq!(fs::read_to_string(root.join("legacy/VULNERABILITIES.md")).unwrap(), "# hand-written\n");

        // Second run: everything is cached, nothing is queried.
        queried.lock().unwrap().clear();
        let (tx, _rx) = mpsc::channel();
        assert_eq!(vuln_scan(&root, &[], &mut store, false, &AtomicBool::new(false), &tx, &query, &fetch), None);
        assert!(queried.lock().unwrap().is_empty());

        // A failing lookup must never produce a clean result.
        let failing = |_: &[(Ecosystem, String, String)]| -> Result<Vec<Vec<String>>, String> { Err("offline".into()) };
        let (tx, rx) = mpsc::channel();
        let error = vuln_scan(&root, &[], &mut store, true, &AtomicBool::new(false), &tx, &failing, &fetch);
        assert!(error.unwrap().contains("offline"));
        for event in rx.try_iter() {
            if let VulnEvent::ProjectDone(status, _) = event {
                assert_ne!(status.status, VulnStatus::Safe, "{} passed as safe", status.path.display());
            }
        }
        assert!(fs::read_to_string(root.join(REPORT_FILE)).unwrap().contains("Incomplete"));

        // A hand-written report in the root is never overwritten, and the scan says so.
        fs::write(root.join(REPORT_FILE), "# mine\n").unwrap();
        let (tx, _rx) = mpsc::channel();
        let error = vuln_scan(&root, &[], &mut store, false, &AtomicBool::new(false), &tx, &query, &fetch);
        assert!(error.unwrap().contains("not written by devclean"));
        assert_eq!(fs::read_to_string(root.join(REPORT_FILE)).unwrap(), "# mine\n");
        fs::remove_dir_all(&root).unwrap();
    }

    fn plan_finding(project: &Path, ecosystem: Ecosystem, package: &str, version: &str, id: &str, fixed: Option<&str>) -> Finding {
        Finding {
            project: project.to_path_buf(),
            ecosystem,
            package: package.into(),
            version: version.into(),
            direct: false,
            advisory: Advisory {
                id: id.into(),
                aliases: vec![],
                summary: format!("{id} summary"),
                details: String::new(),
                severity: Severity::High,
                score: None,
                published: String::new(),
                modified: String::new(),
                references: vec![],
                withdrawn: false,
            },
            fixed_in: fixed.map(Into::into),
            confirmed: true,
            source: "package-lock.json".into(),
        }
    }

    fn plan_status(path: &Path, status: VulnStatus) -> ProjectStatus {
        let mut project = ProjectStatus::unscanned(path.to_path_buf(), vec![]);
        project.status = status;
        project.scanned_at = Some(1_795_000_000);
        project
    }

    /// One package in two projects at two versions: one section, the highest fix, a command per project.
    #[test]
    fn fix_plan_groups_by_package() {
        let root = PathBuf::from("C:\\code");
        let (a, b, c) = (root.join("a"), root.join("b"), root.join("c"));
        let report = VulnReport::stored(
            root.clone(),
            vec![
                (
                    plan_status(&a, VulnStatus::Vulnerable),
                    vec![
                        plan_finding(&a, Ecosystem::CratesIo, "rustix", "1.1.5", "RUSTSEC-1", Some("1.1.6")),
                        plan_finding(&a, Ecosystem::Npm, "left-pad", "1.0.0", "GHSA-none", None),
                    ],
                ),
                (
                    plan_status(&b, VulnStatus::Vulnerable),
                    vec![
                        plan_finding(&b, Ecosystem::CratesIo, "rustix", "1.0.2", "RUSTSEC-1", Some("1.0.9")),
                        plan_finding(&b, Ecosystem::CratesIo, "rustix", "1.0.2", "RUSTSEC-2", Some("1.1.10")),
                    ],
                ),
                (plan_status(&c, VulnStatus::Safe), vec![]),
            ],
        );
        let md = render_fix_plan(&report, 1_795_000_000);
        assert!(md.starts_with(REPORT_MARKER));
        assert_eq!(md.matches("### `rustix` → 1.1.10").count(), 1, "{md}");
        assert!(md.contains("| `a` | 1.1.5 | transitive | `cargo update -p rustix --precise 1.1.10` |"), "{md}");
        assert!(md.contains("| `b` | 1.0.2 | transitive | `cargo update -p rustix --precise 1.1.10` |"), "{md}");
        assert!(md.contains("| `rustix` | crates.io | High | 1.0.2, 1.1.5 | 1.1.10 | 2 |"), "{md}");
        let unfixed = md.split("## No fix published").nth(1).expect("no-fix section");
        assert!(unfixed.contains("`left-pad`") && !unfixed.contains("rustix"), "{md}");
        assert!(!md.contains("Incomplete:"));
    }

    #[test]
    fn fix_plan_flags_incomplete_scans_and_keeps_hand_written_files() {
        let dir = std::env::temp_dir().join(format!("devclean-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut report = VulnReport::stored(
            dir.clone(),
            vec![
                (
                    plan_status(&dir.join("web"), VulnStatus::Vulnerable),
                    vec![plan_finding(&dir.join("web"), Ecosystem::Npm, "lodash", "4.17.15", "GHSA-x", Some("4.17.19"))],
                ),
                (plan_status(&dir.join("legacy"), VulnStatus::Incomplete), vec![]),
            ],
        );
        report.error = Some("offline".into());
        let md = render_fix_plan(&report, 1_795_000_000);
        assert!(md.contains("**Incomplete:**") && md.contains("`legacy`") && md.contains("offline"), "{md}");

        let (path, packages) = write_fix_plan(&report).unwrap();
        assert_eq!((path.file_name().unwrap().to_str(), packages), (Some(FIX_PLAN_FILE), 1));
        assert!(fs::read_to_string(&path).unwrap().contains("npm install lodash@4.17.19"));
        // Rewriting its own file is fine; a hand-written one is left alone.
        write_fix_plan(&report).unwrap();
        fs::write(&path, "# my plan\n").unwrap();
        assert!(write_fix_plan(&report).unwrap_err().contains("not written by devclean"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "# my plan\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Talks to api.osv.dev: `cargo test osv_live -- --ignored`.
    #[test]
    #[ignore]
    fn osv_live() {
        let agent = osv_agent();
        let packages = [
            (Ecosystem::Npm, "lodash".to_string(), "4.17.15".to_string()),
            (Ecosystem::PyPI, "requests".to_string(), "2.19.0".to_string()),
        ];
        let results = osv_query_batch(&agent, &packages).unwrap();
        assert!(results.iter().all(|ids| !ids.is_empty()), "{results:?}");
        let (advisory, _) = parse_osv_vuln(&osv_fetch_vuln(&agent, &results[0][0]).unwrap()).unwrap();
        assert!(!advisory.summary.is_empty());
    }

    /// `cargo test render -- --nocapture` prints the full UI.
    #[test]
    fn render_snapshot() {
        let root = fixture("render");
        let mut app = App::new(Some(root.clone()));
        app.report = Some(run_scan(&root));
        app.relic_state.select(Some(0));
        let mut terminal = Terminal::new(TestBackend::new(150, 40)).unwrap();
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..buffer.area.height {
            let line: String = (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect();
            println!("{line}");
        }
        app.mode = Mode::Confirm;
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 8..32 {
            let line: String = (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect();
            println!("{line}");
        }

        // Vulnerability panel and project map.
        let (advisory, _) = parse_osv_vuln(LODASH_VULN).unwrap();
        let web = root.join("web");
        let mut status = ProjectStatus::unscanned(web.clone(), vec![Language::Node]);
        status.status = VulnStatus::Vulnerable;
        status.vuln_count = 1;
        status.max_severity = Some(Severity::High);
        status.scanned_at = Some(1_795_000_000);
        status.dep_count = 42;
        status.coverage = Coverage::Exact;
        let finding = Finding {
            project: web.clone(),
            ecosystem: Ecosystem::Npm,
            package: "lodash".into(),
            version: "4.17.15".into(),
            direct: true,
            advisory,
            fixed_in: Some("4.17.19".into()),
            confirmed: true,
            source: "package-lock.json".into(),
        };
        app.known.insert(web.clone(), status.clone());
        let mut safe = ProjectStatus::unscanned(root.join("rust_app"), vec![Language::Rust]);
        safe.status = VulnStatus::Safe;
        safe.scanned_at = Some(1_795_000_000);
        app.known.insert(safe.path.clone(), safe.clone());
        app.vulns = Some(VulnReport::stored(root.clone(), vec![(status, vec![finding]), (safe, vec![])]));
        app.mode = Mode::Normal;
        app.panel = Panel::Vulns;
        app.tree.reveal(&web);
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..buffer.area.height {
            let line: String = (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect();
            println!("{line}");
        }
        app.mode = Mode::Projects(String::new());
        app.project_state.select(Some(0));
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..12 {
            let line: String = (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect();
            println!("{line}");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}

