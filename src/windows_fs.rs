//! Windows counterparts of the Unix `O_NOFOLLOW` and `openat` file handling.
//!
//! std has no handle-relative open on Windows. Instead, a final component is
//! opened as itself and refused if it is any reparse point (symlink, junction,
//! mount point or placeholder), and a directory is pinned by a handle that does
//! not share delete access, so it cannot be renamed, removed or replaced while
//! the handle is held.
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

// Windows SDK values; std exposes the flags field but not the constants.
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Opens `path` with `options`, refusing a final component that is a reparse point.
pub(crate) fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    refuse_reparse_point(&file)?;
    Ok(file)
}

/// A directory that stays at its path for as long as this value lives.
#[derive(Debug)]
pub(crate) struct PinnedDir {
    path: PathBuf,
    _handle: File,
}

impl PinnedDir {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        refuse_reparse_point(&handle)?;
        if !handle.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a directory",
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            _handle: handle,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Flushes the directory's entries to disk, like `fsync` on a Unix directory.
    ///
    /// `FlushFileBuffers` needs a handle with write access, which the pin does
    /// not take so that read-only directories can be pinned too.
    pub(crate) fn sync(&self) -> io::Result<()> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&self.path)?
            .sync_all()
    }
}

fn refuse_reparse_point(file: &File) -> io::Result<()> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "reparse point"));
    }
    Ok(())
}
