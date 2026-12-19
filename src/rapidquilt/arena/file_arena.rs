// Licensed under the MIT license. See LICENSE.md

use std::marker::PhantomData;
use std::vec::Vec;
use std::io;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use super::{Arena, Stats};


/// Utility that reads files and keeps them loaded in immovable place in memory
/// for its lifetime. So the returned byte slices can be used as long as the
/// object of this struct is alive.
pub struct FileArena<'a> {
    files: Mutex<Vec<Box<[u8]>>>,
    _phantom: PhantomData<&'a [u8]>,
}

impl FileArena<'_> {
    pub fn new() -> Self {
        Self {
            files: Mutex::new(Vec::new()),
            _phantom: PhantomData,
        }
    }
}

impl<'a> Arena for FileArena<'a> {
    /// Load the file and return byte slice of its complete content. The slice
    /// is valid as long as this object is alive. (Same lifetimes.)
    fn load_file(&self, path: &Path) -> Result<&'a [u8], io::Error> {
        let data = fs::read(path)?.into_boxed_slice();

        // SAFETY: We guarantee to the compiler that we will hold the content
        // of the Box for as long as we are alive. We will place the Box into
        // the `files` Vec and we never delete items from there. Reallocating
        // the `files` backing storage doesn't affect the content of the Boxes.
        let slice = unsafe { &*(&*data as *const [u8]) };

        self.files.lock().unwrap().push(data); // NOTE(unwrap): If the lock is poisoned, some other thread panicked. We may as well.

        Ok(slice)
    }

    /// Read a symbolic link and return byte slice of its value. The slice is
    /// valid as long as this object is alive. (Same lifetimes.)
    fn load_symlink(&self, path: &Path) -> Result<&'a [u8], io::Error> {
        let data = path.read_link()?.into_os_string().into_encoded_bytes().into_boxed_slice();

        // SAFETY: Same explanation as in load_file().
        let slice = unsafe { &*(&*data as *const [u8]) };

        self.files.lock().unwrap().push(data); // NOTE(unwrap): If the lock is poisoned, some other thread panicked. We may as well.

        Ok(slice)
    }

    /// Get statistics
    fn stats(&self) -> Stats {
        let files = self.files.lock().unwrap(); // NOTE(unwrap): If the lock is poisoned, some other thread panicked. We may as well.

        Stats {
            loaded_files: files.len(),
            total_size: files.iter().map(|f| f.len()).sum(),
        }
    }
}

#[cfg(test)]
#[test]
fn test_empty() {
    super::test_empty(&FileArena::new())
}

#[cfg(test)]
#[test]
fn test_regular() -> Result<(), io::Error> {
    super::test_regular(&FileArena::new())
}

#[cfg(test)]
#[test]
fn test_directory() -> Result<(), io::Error> {
    let work_dir = tempfile::tempdir()?;
    let arena = FileArena::new();
    let content = arena.load_file(&work_dir.path());
    assert!(matches!(content, Err(error) if error.kind() == io::ErrorKind::IsADirectory));

    Ok(())
}

#[cfg(unix)]
#[cfg(test)]
#[test]
fn test_symlink() -> Result<(), io::Error> {
    super::test_symlink(&FileArena::new())
}
