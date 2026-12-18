// Licensed under the MIT license. See LICENSE.md

use std::sync::Mutex;


#[derive(Default)]
pub struct ByteArena(Mutex<Vec<Box<[u8]>>>);

impl ByteArena {
    pub fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    #[allow(clippy::mut_from_ref)]
    pub fn alloc_bytes(&self, size: usize) -> &mut [u8] {
        let mut data = vec![0u8; size].into_boxed_slice();

        // SAFETY: data is tied to &self, and we place the Box into the
        // contained Vec and never remove it from there.
        let slice = unsafe { &mut *(&mut *data as *mut [u8]) };

        // NOTE(unwrap): If the lock is poisoned, some other thread panicked.
        // We may as well.
        self.0.lock().unwrap().push(data);

        slice
    }
}

// SAFETY: ByteArena uses a Mutex to protect the shared Vec.
unsafe impl Sync for ByteArena { }

#[cfg(test)]
#[test]
fn test_alloc_bytes()
{
    let arena = ByteArena::new();

    // Small allocation (likely to succeed)
    let bytes = arena.alloc_bytes(10);
    assert_eq!(bytes, &[0u8; 10][..]);
}
