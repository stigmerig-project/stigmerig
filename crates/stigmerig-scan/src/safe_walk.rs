//! Reparse-safe, airgap-enforcing directory walker.

use crate::ScanError;
use std::fs::{self, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use stigmerig_domain::sanitize::redact_sentinel_or_marker_path;

/// Default maximum directory traversal depth.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Default excluded directory names (case-insensitive).
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".stigmerig",
    ".worktrees",
    "restricted",
    "personal",
    "node_modules",
    "target",
    "__pycache__",
];
/// Airgap sentinel filename (case-insensitive).
pub const SENTINEL_FILENAME_LOWER: &str = "do_not_read_unless_requested.md";

/// Options controlling safe recursive traversal.
#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_depth: usize,
    pub exclude_dirs: Vec<String>,
    pub stop_root: Option<PathBuf>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            exclude_dirs: Vec::new(),
            stop_root: None,
        }
    }
}

/// Verified regular non-link entry yielded by [`walk_safe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeEntry {
    pub path: PathBuf,
    pub rel_posix: String,
    pub size_bytes: u64,
}

fn redacted_display(path: &Path) -> String {
    redact_sentinel_or_marker_path(&path.to_string_lossy())
}

/// Return `true` if `meta` represents a symlink or Windows reparse point/junction.
#[must_use]
pub fn is_reparse_metadata(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Return `true` if `path` is a POSIX symlink or Windows reparse point/junction.
#[must_use]
pub fn is_reparse_or_junction(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_reparse_metadata(&meta))
}

/// Validate a relative path string against NUL bytes, leading slashes, drive prefixes, and `..`.
///
/// # Errors
/// Returns [`ScanError::UnsafePath`] if any validation check fails.
pub fn validate_relative_path(rel_path: &str) -> Result<Vec<String>, ScanError> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(ScanError::UnsafePath("empty or NUL byte path".to_string()));
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(ScanError::UnsafePath(redact_sentinel_or_marker_path(rel_path)));
    }
    let bytes = rel_path.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err(ScanError::UnsafePath(redact_sentinel_or_marker_path(rel_path)));
    }
    let mut parts = Vec::new();
    for seg in rel_path.replace('\\', "/").split('/') {
        if seg == ".." {
            return Err(ScanError::UnsafePath(redact_sentinel_or_marker_path(rel_path)));
        }
        if !seg.is_empty() && seg != "." {
            parts.push(seg.to_string());
        }
    }
    if parts.is_empty() {
        return Err(ScanError::UnsafePath("empty normalized path".to_string()));
    }
    Ok(parts)
}

/// Return `true` when `dir_name` matches built-in or configured excluded dirs case-insensitively.
#[must_use]
pub fn is_excluded_dir_name(dir_name: &str, extra_excludes: &[String]) -> bool {
    let low = dir_name.to_ascii_lowercase();
    if DEFAULT_EXCLUDED_DIRS.iter().any(|d| *d == low) {
        return true;
    }
    extra_excludes.iter().any(|d| d.to_ascii_lowercase() == low)
}

/// Return `true` if `path` contains a sentinel directory segment (`restricted` or `personal`).
#[must_use]
pub fn has_sentinel_segment(rel_parts: &[String]) -> bool {
    rel_parts.iter().any(|p| {
        let low = p.to_ascii_lowercase();
        low == "restricted" || low == "personal" || low == SENTINEL_FILENAME_LOWER
    })
}

/// Check directly inside `dir` for `DO_NOT_READ_UNLESS_REQUESTED.md` (fail closed on read error).
///
/// # Errors
/// Returns [`ScanError::Io`] if the directory cannot be read.
pub fn dir_has_sentinel_marker(dir: &Path) -> Result<bool, ScanError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| ScanError::Io(format!("read_dir {}: {e}", redacted_display(dir))))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|e| ScanError::Io(format!("dir_entry {}: {e}", redacted_display(dir))))?;
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == SENTINEL_FILENAME_LOWER {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Return `true` if `path` or any ancestor up to `stop_root` contains a sentinel marker or fails closed.
#[must_use]
pub fn has_sentinel_ancestor(path: &Path, stop_root: Option<&Path>) -> bool {
    let mut cur = Some(path);
    while let Some(node) = cur {
        if node.is_dir() && dir_has_sentinel_marker(node).unwrap_or(true) {
            return true;
        }
        if stop_root.is_some_and(|stop| node == stop) {
            break;
        }
        cur = node.parent();
    }
    false
}

/// Return `true` if `path` or any ancestor up to `stop_root` is a symlink or reparse junction.
#[must_use]
pub fn has_reparse_ancestor(path: &Path, stop_root: Option<&Path>) -> bool {
    let mut cur = Some(path);
    while let Some(node) = cur {
        if is_reparse_or_junction(node) {
            return true;
        }
        if stop_root.is_some_and(|stop| node == stop) {
            break;
        }
        cur = node.parent();
    }
    false
}

/// Open a regular non-link file and read up to `max_bytes`.
///
/// Uses `O_NOFOLLOW | O_NONBLOCK` and `fstat` on Unix; checks reparse metadata on all platforms.
///
/// # Errors
/// Returns [`ScanError`] on symlink/reparse, non-regular file, size cap exceeded, or I/O failure.
pub fn read_regular_nonlink_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ScanError> {
    if is_reparse_or_junction(path) {
        return Err(ScanError::UnsafePath(redacted_display(path)));
    }
    let file = open_nonlink_file(path)?;
    let meta = file
        .metadata()
        .map_err(|e| ScanError::Io(format!("fstat {}: {e}", redacted_display(path))))?;
    if !meta.file_type().is_file() || is_reparse_metadata(&meta) {
        return Err(ScanError::UnsafePath(redacted_display(path)));
    }
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(ScanError::UnsafePath(format!(
            "file exceeds {max_bytes} bytes: {}",
            redacted_display(path)
        )));
    }
    let mut buf = Vec::new();
    let cap = limit.saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| ScanError::Io(format!("read {}: {e}", redacted_display(path))))?;
    if buf.len() > max_bytes {
        return Err(ScanError::UnsafePath(format!(
            "file exceeds {max_bytes} bytes: {}",
            redacted_display(path)
        )));
    }
    Ok(buf)
}

/// Return `true` when `path` is a write target with more than one hard link (`st_nlink > 1`).
///
/// # Errors
/// Returns [`ScanError::UnsafePath`] if the target has multiple hard links.
pub fn guard_write_target_no_hardlink(path: &Path) -> Result<(), ScanError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ScanError::Io(format!("lstat {}: {e}", redacted_display(path)))),
    };
    if is_reparse_metadata(&meta) {
        return Err(ScanError::UnsafePath(redacted_display(path)));
    }
    if file_link_count(path)? > 1 {
        return Err(ScanError::UnsafePath(format!(
            "refusing hardlinked write target: {}",
            redacted_display(path)
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn file_link_count(path: &Path) -> Result<u64, ScanError> {
    use std::os::unix::fs::MetadataExt;
    let file = open_nonlink_file(path)?;
    let meta = file
        .metadata()
        .map_err(|e| ScanError::Io(format!("fstat {}: {e}", redacted_display(path))))?;
    Ok(meta.nlink())
}

#[cfg(windows)]
#[repr(C)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[cfg(windows)]
extern "system" {
    fn GetFileInformationByHandle(
        h_file: *mut std::ffi::c_void,
        info: *mut ByHandleFileInformation,
    ) -> i32;
}

#[cfg(windows)]
fn file_link_count(path: &Path) -> Result<u64, ScanError> {
    use std::os::windows::io::AsRawHandle;

    let file = open_nonlink_file(path)?;
    let mut info = ByHandleFileInformation {
        file_attributes: 0,
        creation_time: [0; 2],
        last_access_time: [0; 2],
        last_write_time: [0; 2],
        volume_serial_number: 0,
        file_size_high: 0,
        file_size_low: 0,
        number_of_links: 0,
        file_index_high: 0,
        file_index_low: 0,
    };
    // SAFETY: `file` owns a valid Windows handle and `info` is an initialized stack struct.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(ScanError::Io(format!(
            "GetFileInformationByHandle {}: {err}",
            redacted_display(path)
        )));
    }
    Ok(u64::from(info.number_of_links))
}

#[cfg(not(any(unix, windows)))]
fn file_link_count(_path: &Path) -> Result<u64, ScanError> {
    Ok(1)
}

#[cfg(unix)]
fn open_nonlink_file(path: &Path) -> Result<fs::File, ScanError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ScanError::UnsafePath("NUL byte in path".to_string()))?;
    // SAFETY: `c_path` is a valid NUL-terminated string for the duration of `open`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(ScanError::UnsafePath(format!(
            "open {}: {err}",
            redacted_display(path)
        )));
    }
    // SAFETY: `fd` is a newly opened owned descriptor checked >= 0.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(windows)]
fn open_nonlink_file(path: &Path) -> Result<fs::File, ScanError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|e| ScanError::Io(format!("open {}: {e}", redacted_display(path))))?;
    let meta = file
        .metadata()
        .map_err(|e| ScanError::Io(format!("fstat {}: {e}", redacted_display(path))))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.file_type().is_file() {
        return Err(ScanError::UnsafePath(redacted_display(path)));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_nonlink_file(path: &Path) -> Result<fs::File, ScanError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| ScanError::Io(format!("lstat {}: {e}", redacted_display(path))))?;
    if is_reparse_metadata(&meta) || !meta.file_type().is_file() {
        return Err(ScanError::UnsafePath(redacted_display(path)));
    }
    fs::File::open(path)
        .map_err(|e| ScanError::Io(format!("open {}: {e}", redacted_display(path))))
}

fn verify_dir_handle_nonreparse(dir: &Path) -> Result<(), ScanError> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::FromRawFd;

        let c_path = CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| ScanError::UnsafePath("NUL byte in dir path".to_string()))?;
        // SAFETY: `c_path` is a valid NUL-terminated string for `open`.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(ScanError::UnsafePath(redacted_display(dir)));
        }
        // SAFETY: `fd` is a newly opened owned descriptor checked >= 0.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .map_err(|e| ScanError::Io(format!("fstat dir {}: {e}", redacted_display(dir))))?;
        if !meta.file_type().is_dir() || is_reparse_metadata(&meta) {
            return Err(ScanError::UnsafePath(redacted_display(dir)));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)
            .map_err(|e| ScanError::Io(format!("open dir {}: {e}", redacted_display(dir))))?;
        let meta = handle
            .metadata()
            .map_err(|e| ScanError::Io(format!("fstat dir {}: {e}", redacted_display(dir))))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.file_type().is_dir() {
            return Err(ScanError::UnsafePath(redacted_display(dir)));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| ScanError::Io(format!("lstat dir {}: {e}", redacted_display(dir))))?;
        if is_reparse_metadata(&meta) || !meta.file_type().is_dir() {
            return Err(ScanError::UnsafePath(redacted_display(dir)));
        }
        Ok(())
    }
}

fn path_has_sentinel_component(root: &Path, stop_root: Option<&Path>) -> bool {
    let rel = stop_root.and_then(|s| root.strip_prefix(s).ok()).unwrap_or(root);
    rel.components().any(|comp| {
        let name = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        name == "restricted" || name == "personal" || name == SENTINEL_FILENAME_LOWER
    })
}

fn check_walk_root(root: &Path, stop_root: Option<&Path>) -> Result<(), ScanError> {
    if root.to_string_lossy().contains('\0') {
        return Err(ScanError::UnsafePath("NUL byte in root path".to_string()));
    }
    if path_has_sentinel_component(root, stop_root) {
        return Err(ScanError::UnsafePath("[REDACTED_SENTINEL_PATH]".to_string()));
    }
    if has_reparse_ancestor(root, stop_root) {
        return Err(ScanError::UnsafePath(redacted_display(root)));
    }
    let meta = fs::symlink_metadata(root)
        .map_err(|e| ScanError::Io(format!("lstat {}: {e}", redacted_display(root))))?;
    if is_reparse_metadata(&meta) {
        return Err(ScanError::UnsafePath(redacted_display(root)));
    }
    if meta.is_dir() && has_sentinel_ancestor(root, stop_root) {
        return Err(ScanError::UnsafePath("[REDACTED_SENTINEL_PATH]".to_string()));
    }
    Ok(())
}

fn walk_dir_recursive(
    root: &Path,
    dir: &Path,
    depth: usize,
    opts: &WalkOptions,
    out: &mut Vec<SafeEntry>,
) -> Result<(), ScanError> {
    if depth > opts.max_depth {
        return Ok(());
    }
    verify_dir_handle_nonreparse(dir)?;
    if dir_has_sentinel_marker(dir)? {
        return Ok(());
    }
    let mut children = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| ScanError::Io(format!("read_dir {}: {e}", redacted_display(dir))))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|e| ScanError::Io(format!("dir_entry {}: {e}", redacted_display(dir))))?;
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        process_child(root, &child, depth, opts, out)?;
    }
    Ok(())
}

fn process_child(
    root: &Path,
    child: &Path,
    depth: usize,
    opts: &WalkOptions,
    out: &mut Vec<SafeEntry>,
) -> Result<(), ScanError> {
    let name = child
        .file_name()
        .map_or_default(|n| n.to_string_lossy().to_string());
    if name.contains('\0') {
        return Err(ScanError::UnsafePath("NUL byte in entry name".to_string()));
    }
    let meta = fs::symlink_metadata(child)
        .map_err(|e| ScanError::Io(format!("lstat {}: {e}", redacted_display(child))))?;
    if is_reparse_metadata(&meta) {
        return Ok(());
    }
    if meta.is_dir() {
        if is_excluded_dir_name(&name, &opts.exclude_dirs) {
            return Ok(());
        }
        return walk_dir_recursive(root, child, depth + 1, opts, out);
    }
    if !meta.is_file() || name.eq_ignore_ascii_case(SENTINEL_FILENAME_LOWER) {
        return Ok(());
    }
    let rel = child
        .strip_prefix(root)
        .map_err(|_| ScanError::UnsafePath(redacted_display(child)))?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    let parts = validate_relative_path(&rel_posix)?;
    if has_sentinel_segment(&parts) {
        return Ok(());
    }
    out.push(SafeEntry {
        path: child.to_path_buf(),
        rel_posix,
        size_bytes: meta.len(),
    });
    Ok(())
}

/// Walk `root` deterministically while enforcing reparse, traversal, and airgap rules.
///
/// # Errors
/// Returns [`ScanError`] on unsafe root paths, unreadable dirs, or sentinel encounters.
pub fn walk_safe(root: &Path, opts: &WalkOptions) -> Result<Vec<SafeEntry>, ScanError> {
    let stop = opts.stop_root.as_deref();
    check_walk_root(root, stop)?;
    let meta = fs::symlink_metadata(root)
        .map_err(|e| ScanError::Io(format!("lstat {}: {e}", redacted_display(root))))?;
    if meta.is_file() {
        let name = root
            .file_name()
            .map_or_default(|n| n.to_string_lossy().to_string());
        if name.eq_ignore_ascii_case(SENTINEL_FILENAME_LOWER) {
            return Err(ScanError::UnsafePath(redacted_display(root)));
        }
        if root.parent().is_some_and(|p| has_sentinel_ancestor(p, stop)) {
            return Err(ScanError::UnsafePath("[REDACTED_SENTINEL_PATH]".to_string()));
        }
        return Ok(vec![SafeEntry {
            path: root.to_path_buf(),
            rel_posix: name,
            size_bytes: meta.len(),
        }]);
    }
    let mut out = Vec::new();
    walk_dir_recursive(root, root, 0, opts, &mut out)?;
    out.sort_by(|a, b| a.rel_posix.cmp(&b.rel_posix));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardlink_write_target_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("stigmerig-hlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;
        let orig = base.join("orig.txt");
        let link = base.join("link.txt");
        fs::write(&orig, "hello")?;
        assert!(guard_write_target_no_hardlink(&orig).is_ok());
        fs::hard_link(&orig, &link)?;
        assert!(guard_write_target_no_hardlink(&orig).is_err());
        assert!(guard_write_target_no_hardlink(&link).is_err());
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
