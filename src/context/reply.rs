// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::native;
use std::ffi::{c_char, CStr};
use std::ptr::NonNull;

// NonNull keeps this owner thread-bound. No Clone, Copy or formatting.
pub(super) struct OwnedReply {
    base: NonNull<c_char>,
    len: usize,
}

impl OwnedReply {
    /// # Safety
    /// Transfer exclusive ownership of a live, writable C allocation whose
    /// base can be passed to free. It must satisfy CStr::from_ptr through
    /// the first NUL, with no aliases used until release.
    pub(super) unsafe fn new(base: NonNull<c_char>) -> Self {
        // SAFETY: The caller guarantees a readable, terminated string.
        let len = unsafe { CStr::from_ptr(base.as_ptr()) }.to_bytes().len();
        Self { base, len }
    }

    pub(super) fn read<R>(self, reader: impl FnOnce(&[u8]) -> R) -> R {
        // SAFETY: The original bytes remain live and immutable throughout
        // the scoped reader. Its return value cannot borrow them.
        let bytes = unsafe { std::slice::from_raw_parts(self.base.as_ptr().cast(), self.len) };
        reader(bytes)
    }
}

impl Drop for OwnedReply {
    fn drop(&mut self) {
        for i in 0..self.len {
            // SAFETY: The reader borrow has ended. Each initialized byte
            // before the NUL is writable and exclusively owned.
            unsafe { self.base.as_ptr().add(i).write_volatile(0) };
        }
        // SAFETY: The guard uniquely owns the original C allocation.
        unsafe { native::release(self.base) };
    }
}

#[cfg(test)]
mod tests {
    use super::OwnedReply;
    use crate::native::probe;
    use std::ffi::CStr;
    use std::panic::catch_unwind;

    fn synthetic(value: &CStr) -> OwnedReply {
        let ptr = probe::allocate(value);
        // SAFETY: Transfer the only writable, terminated C allocation to the guard.
        unsafe { OwnedReply::new(ptr) }
    }

    #[test]
    fn reply_drop_once() {
        let reply = synthetic(c"\xffprobe");
        let matched = reply.read(|bytes| {
            assert_eq!(probe::counts(), (0, 0));
            bytes == b"\xffprobe"
        });
        assert!(matched);
        assert_eq!(probe::finish(), (1, 1));
    }

    #[test]
    fn reply_reader_panics() {
        let result = catch_unwind(|| {
            synthetic(c"\xffprobe").read(|bytes| {
                if bytes == b"\xffprobe" {
                    panic!("reader");
                }
            });
        });
        assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"reader"));
        assert_eq!(probe::finish(), (1, 1));
    }

    #[test]
    fn empty_reply() {
        assert!(synthetic(c"").read(|bytes| bytes.is_empty()));
        assert_eq!(probe::finish(), (1, 1));
    }
}
