//! Atomic publication of discovery records in an application-owned directory.

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
use windows::{open_record, replace};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// How a record is written and read. The default is what [`publish_record`]
/// and [`RecordSlot`] have always done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordOptions {
    durable: bool,
    #[cfg(unix)]
    mode: u32,
    read_limit: u64,
}

impl Default for RecordOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl RecordOptions {
    /// Not durable, mode 0600, and a 64 KiB read limit.
    pub const fn new() -> Self {
        Self {
            durable: false,
            #[cfg(unix)]
            mode: 0o600,
            read_limit: 64 * 1024,
        }
    }

    /// Make the rename itself survive a crash, not only the contents.
    ///
    /// On Unix the parent directory is synced after the rename. Windows has no
    /// directory sync, so the record is flushed again after the rename,
    /// through the publisher's own handle. On a file system without POSIX
    /// renames the record is reopened by name for that, and the open waits out
    /// a concurrent replacement as [`RecordSlot::read`] does. An error from
    /// that step means the record is in place but may not survive a crash:
    /// it carries [`NotDurable`], and [`record_published`] is true for it.
    pub const fn durable(mut self, durable: bool) -> Self {
        self.durable = durable;
        self
    }

    /// Permission bits of a published record, set before any contents are
    /// written. Choosing anything wider than 0600 is the caller's decision.
    #[cfg(unix)]
    pub const fn mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }

    /// Largest record [`RecordSlot::read`], [`RecordSlot::replace_if`] and
    /// [`RecordSlot::remove_if`] read, in bytes. A longer one is refused.
    /// `repair` and `remove_if_matches` keep their original comparison.
    pub const fn read_limit(mut self, bytes: u64) -> Self {
        self.read_limit = bytes;
        self
    }
}

/// Replace a discovery record atomically, after syncing its complete contents.
///
/// The parent directory must already exist and belong to the application.
/// Temporary files stay on the same filesystem, are created exclusively, and
/// are removed on failure. On Unix their permissions are set to 0600 before any
/// contents are written. The caller remains responsible for directory security,
/// record format, ownership and eventual discovery repair after a crash. The
/// directory is not synced; this does not promise survival across power loss.
/// With `durable`, [`publish_record_with`] syncs it.
///
/// A reader reads either the old record or the new one, never part of one.
/// On Windows the temporary file is renamed through its own handle with POSIX
/// semantics, falling back to `std::fs::rename` on a file system without
/// them. Neither makes the replacement atomic for an open running at the same
/// time: the open can fail with `PermissionDenied`, or find no record while
/// the rename is in progress. [`RecordSlot::read`] and the slot's other reads
/// retry both; any other reader must too. The publisher keeps its handle open
/// for a moment after the rename, longer with `durable` while it flushes: a
/// reader that does not share write and delete access can get a sharing
/// violation then. `File::open` shares both.
pub fn publish_record(path: &Path, contents: &[u8]) -> io::Result<()> {
    publish_record_with(path, contents, RecordOptions::new())
}

/// [`publish_record`] with a chosen mode and durability.
///
/// With `durable`, an error can come after the rename, when the new record
/// is already visible. That error wraps [`NotDurable`] and keeps the kind of
/// the failure; [`record_published`] tells it apart from an error that left
/// the old record in place.
pub fn publish_record_with(path: &Path, contents: &[u8], options: RecordOptions) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let filename = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "discovery path needs a filename",
        )
    })?;
    let (temporary, mut file): (Temporary, File) = loop {
        let mut name = OsString::from(".");
        name.push(filename);
        name.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let temporary = parent.join(name);
        let mut open = OpenOptions::new();
        open.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            open.access_mode(windows::ACCESS);
        }
        match open.open(&temporary) {
            Ok(file) => break (Temporary(temporary), file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(options.mode))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    replace(file, &temporary.0, path, options.durable)
}

/// The record was published, but the step that makes its rename survive a
/// crash failed.
///
/// A durable [`publish_record_with`], [`RecordSlot::replace`],
/// [`RecordSlot::repair`] or [`RecordSlot::replace_if`] returns this inside
/// an [`io::Error`] of the same kind as the failure, which is its
/// [`source`](std::error::Error::source). Readers already see the new
/// record, so a caller must not treat the publication as not having
/// happened. Test for it with [`record_published`].
#[derive(Debug)]
pub struct NotDurable(io::Error);

impl std::fmt::Display for NotDurable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "record published, but may not survive a crash: {}",
            self.0
        )
    }
}

impl std::error::Error for NotDurable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Mark an error from the durability step after a rename.
fn not_durable(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), NotDurable(error))
}

/// Whether an error from a publication came after the new record became
/// visible, so the record is published but may not survive a crash. False
/// for every other error: those leave the previous record, or none, in place.
pub fn record_published(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<NotDurable>())
}

/// Close the written temporary file and rename it over the record. With
/// `durable`, sync the directory, so the rename survives a crash.
#[cfg(not(windows))]
fn replace(file: File, from: &Path, to: &Path, durable: bool) -> io::Result<()> {
    drop(file);
    std::fs::rename(from, to)?;
    if durable {
        // The temporary is named inside the record's directory.
        let directory = from.parent().expect("a temporary has a directory");
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(not_durable)?;
    }
    Ok(())
}

/// Open a record. A Unix rename replaces the name in one step, so an open
/// finds the old record or the new one.
#[cfg(not(windows))]
fn open_record(open: &OpenOptions, path: &Path) -> io::Result<File> {
    open.open(path)
}

/// What [`open_regular`] found at a record's path.
enum Opened {
    /// Nothing is there.
    Missing,
    /// Something other than a regular file is there, a symlink included.
    NotRegular,
    /// A regular file, open for reading.
    Regular(File),
}

/// Open a record that must be a regular file.
///
/// The record is opened first and checked through that handle, so what is
/// read is the version that was opened. A symlink is not followed (Unix
/// `O_NOFOLLOW`, Windows `FILE_FLAG_OPEN_REPARSE_POINT`), and on Unix the open
/// does not wait for a writer if the record is a FIFO.
fn open_regular(path: &Path) -> io::Result<Opened> {
    let mut open = OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) and
        // FILE_FLAG_BACKUP_SEMANTICS (0x0200_0000): open a link itself, and a
        // directory at all, so both are refused below.
        open.custom_flags(0x0220_0000);
    }
    let file = match open_record(&open, path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Opened::Missing),
        // O_NOFOLLOW reports a symlink as ELOOP.
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(Opened::NotRegular),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Ok(Opened::NotRegular);
    }
    Ok(Opened::Regular(file))
}

/// Read a record that must be a regular file no longer than `limit` bytes.
/// Missing is `None`; anything [`open_regular`] refuses is `InvalidData`.
fn read_regular(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match open_regular(path)? {
        Opened::Missing => return Ok(None),
        Opened::NotRegular => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "record is not a regular file",
            ));
        }
        Opened::Regular(file) => file,
    };
    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record is longer than its read limit",
        ));
    }
    Ok(Some(contents))
}

/// Create `dir` if needed and check that it is private to this user.
///
/// Use it for a directory the application owns: an existing directory is
/// changed to mode 0700 on Unix. The directory itself must not be a symlink,
/// or a junction on Windows. On Unix it must belong to the effective user.
/// Either refusal is `PermissionDenied`. Ancestors are not checked, but on
/// Unix any this call creates are made 0700 too, and no directory it creates
/// is ever more open than that. On Windows, the ACL the directory inherits
/// decides who else may use it.
#[cfg(feature = "local")]
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    create_private_dirs(dir)?;
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    let metadata = std::fs::symlink_metadata(dir)?;
    if !metadata.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != crate::local::unix::own_uid() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Create `dir` and any missing ancestors with mode 0700, outermost first.
///
/// Each directory is created with that mode, never more open, and changed to
/// exactly 0700 in case the umask removed some of the owner's access.
/// Directories that already exist, and anything else already at a path, are
/// left as they are.
#[cfg(all(unix, feature = "local"))]
pub(crate) fn create_private_dirs(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    let created = match builder.create(dir) {
        // An empty parent, of a relative name, fails here too: NotFound.
        Err(error) if error.kind() == io::ErrorKind::NotFound => match dir.parent() {
            Some(parent) => {
                create_private_dirs(parent)?;
                builder.create(dir)
            }
            None => Err(error),
        },
        created => created,
    };
    match created {
        Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// A discovery slot whose publishers and conditional cleanup share a lock.
/// Use the same slot path in every generation. Lock files remain persistent.
#[derive(Clone, Debug)]
pub struct RecordSlot(PathBuf, RecordOptions);
impl RecordSlot {
    /// Address an existing application-owned directory. This performs no I/O.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into(), RecordOptions::new())
    }

    /// Publish and read with `options` instead of the defaults.
    pub fn options(mut self, options: RecordOptions) -> Self {
        self.1 = options;
        self
    }

    fn lock(&self) -> io::Result<crate::ProcessLock> {
        let mut lock = self.0.as_os_str().to_owned();
        lock.push(".record.lock");
        crate::ProcessLock::acquire_until(
            &lock,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )?
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    /// Atomically publish while excluding conditional cleanup by older owners.
    ///
    /// With durable options, this and the other publishing methods can fail
    /// after the record is published; see [`record_published`].
    pub fn replace(&self, contents: &[u8]) -> io::Result<()> {
        let _lock = self.lock()?;
        publish_record_with(&self.0, contents, self.1)
    }

    /// Restore an owned record only if its contents differ. The caller must
    /// still be authorized to advertise this endpoint; a lock does not elect it.
    ///
    /// Anything at the path that is not a regular file, such as a symlink or
    /// a FIFO, differs and is replaced; a symlink's target is neither read
    /// nor changed.
    pub fn repair(&self, contents: &[u8]) -> io::Result<bool> {
        let _lock = self.lock()?;
        if self.matches(contents)? {
            return Ok(false);
        }
        publish_record_with(&self.0, contents, self.1)?;
        Ok(true)
    }

    /// Publish `contents` only if `replace` accepts the current record, or
    /// `None` when there is none. The record is read and the predicate runs
    /// under the slot lock, so no other slot user changes it in between.
    /// True if published.
    pub fn replace_if(
        &self,
        contents: &[u8],
        replace: impl FnOnce(Option<&[u8]>) -> bool,
    ) -> io::Result<bool> {
        let _lock = self.lock()?;
        let current = read_regular(&self.0, self.1.read_limit)?;
        if !replace(current.as_deref()) {
            return Ok(false);
        }
        publish_record_with(&self.0, contents, self.1)?;
        Ok(true)
    }

    /// Remove only the exact record still belonging to this owner. A successor's
    /// publication cannot race between the comparison and unlink. Anything at
    /// the path that is not a regular file does not match and is left alone.
    pub fn remove_if_matches(&self, contents: &[u8]) -> io::Result<bool> {
        let _lock = self.lock()?;
        if !self.matches(contents)? {
            return Ok(false);
        }
        std::fs::remove_file(&self.0)?;
        Ok(true)
    }

    /// Remove the record only if `remove` accepts its contents, under the
    /// slot lock. A missing record is false, without calling the predicate.
    pub fn remove_if(&self, remove: impl FnOnce(&[u8]) -> bool) -> io::Result<bool> {
        let _lock = self.lock()?;
        let Some(current) = read_regular(&self.0, self.1.read_limit)? else {
            return Ok(false);
        };
        if !remove(&current) {
            return Ok(false);
        }
        std::fs::remove_file(&self.0)?;
        Ok(true)
    }

    /// Read the record without the slot lock: publication is atomic, so this
    /// sees one complete version. `None` when there is none. A record that
    /// is not a regular file, a symlink included, or that is longer than the
    /// read limit is `InvalidData`.
    ///
    /// On Windows an open that races a replacement can be refused, or find
    /// no record while the rename is in progress. A refused open is retried a
    /// few times. A missing record is waited for, up to 2 s, while a
    /// temporary file of this record created in the last 10 s shows a
    /// publication in progress; otherwise it is `None` at once.
    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        read_regular(&self.0, self.1.read_limit)
    }

    /// Whether the record is a regular file holding exactly `contents`,
    /// opened as [`open_regular`] opens it. A missing record, or one that is
    /// not a regular file, does not match. At most one byte more than
    /// `contents` is read.
    fn matches(&self, contents: &[u8]) -> io::Result<bool> {
        let Opened::Regular(file) = open_regular(&self.0)? else {
            return Ok(false);
        };
        let mut current = Vec::new();
        file.take(contents.len().saturating_add(1) as u64)
            .read_to_end(&mut current)?;
        Ok(current == contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_temporary_name_already_taken_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record");
        // The next names this process will try. Other tests publishing at the
        // same time may use some of them up first, so take plenty.
        let next = NEXT.load(Ordering::Relaxed);
        let taken: Vec<PathBuf> = (next..next + 64)
            .map(|n| {
                dir.path()
                    .join(format!(".record.{}.{n}.tmp", std::process::id()))
            })
            .collect();
        for name in &taken {
            std::fs::write(name, b"someone else's").unwrap();
        }

        publish_record(&path, b"new").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        for name in &taken {
            assert_eq!(std::fs::read(name).unwrap(), b"someone else's");
        }
    }

    #[test]
    fn a_temporary_that_cannot_be_created_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("record");
        // On another thread, so a retry that never ends fails the test
        // instead of hanging it.
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(publish_record(&path, b"new").map_err(|error| error.kind()));
        });
        let published = finished
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("publishing did not return");
        assert_eq!(published, Err(io::ErrorKind::NotFound));
    }
}
