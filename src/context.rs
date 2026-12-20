// SPDX-License-Identifier: GPL-3.0-or-later

use crate::{native, Error, Status};
use std::alloc::Layout;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::{self, NonNull};
use std::slice;

/// Exclusive access to the application's PAM transaction for one callback.
///
/// Each lookup copies the current item without prompting. Snapshots preserve
/// empty strings and non-UTF-8 bytes. Optional items yield `None` only for null.
pub struct Context<'call> {
    handle: NonNull<c_void>,
    _call: PhantomData<&'call mut c_void>,
}

enum StringItem {
    Service = 1,
    User = 2,
    Tty = 3,
    RemoteHost = 4,
    XDisplay = 11,
}

impl Context<'_> {
    /// Copies the current service name, preserving empty and non-UTF-8 values.
    ///
    /// # Errors
    /// Returns [`Error::InvalidOutput`] for a missing service, or [`Error::Pam`]
    /// or [`Error::UnknownStatus`] if the lookup fails.
    pub fn service(&mut self) -> Result<CString, Error> {
        service_value(self.item(StringItem::Service)?)
    }

    /// Copies the cached user without prompting. A missing user yields `None`.
    ///
    /// An empty name is present. Other modules may change the user after this read.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn cached_user(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::User)
    }

    /// Copies `PAM_RHOST` without resolving the name or deciding locality.
    ///
    /// A missing host leaves the request's origin unknown.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn remote_host(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::RemoteHost)
    }

    /// Copies `PAM_TTY` verbatim, even when it looks like an X display.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn tty(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::Tty)
    }

    /// Copies Linux-PAM's `PAM_XDISPLAY` independently of [`Self::tty`].
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn x_display(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::XDisplay)
    }

    fn item(&mut self, item: StringItem) -> Result<Option<CString>, Error> {
        let mut slot = MaybeUninit::new(ptr::null());
        // SAFETY: The callback holds exclusive access to the live handle; the slot is writable.
        let code =
            unsafe { native::pam_get_item(self.handle.as_ptr(), item as c_int, slot.as_mut_ptr()) };
        // SAFETY: StringItem admits only nullable C strings. Exclusive access
        // keeps PAM's storage stable until the copy finishes.
        unsafe { snapshot(code, &slot) }
    }
}

/// # Safety
/// On success, `slot` must contain null or a pointer satisfying [`CStr::from_ptr`]
/// for the duration of the copy. On failure the slot may be uninitialized.
unsafe fn snapshot(
    code: c_int,
    slot: &MaybeUninit<*const c_void>,
) -> Result<Option<CString>, Error> {
    let status = Status::try_from(code)?;
    if status != Status::SUCCESS {
        return Err(Error::Pam(status));
    }
    // SAFETY: A successful lookup guarantees an initialized pointer.
    let value = unsafe { slot.assume_init() };
    if value.is_null() {
        return Ok(None);
    }
    // SAFETY: The non-null item remains readable and unchanged through its terminator.
    Ok(Some(unsafe { CStr::from_ptr(value.cast()) }.to_owned()))
}

fn service_value(value: Option<CString>) -> Result<CString, Error> {
    value.ok_or(Error::InvalidOutput)
}

/// Module arguments borrowed for one callback.
pub struct Arguments<'call>(Vec<&'call CStr>);

impl<'call> Arguments<'call> {
    /// Preserves the caller's order, duplicates, empty strings and original bytes.
    pub fn as_slice(&self) -> &[&'call CStr] {
        &self.0
    }
}

/// # Safety
/// A non-null `pamh` must be a live PAM handle exclusively available for `'call`,
/// with no concurrent or recursive use. The caller must limit `'call` to this
/// callback and uphold the storage requirements of [`arguments`].
pub(crate) unsafe fn inputs<'call>(
    pamh: *mut c_void,
    argc: c_int,
    argv: *mut *const c_char,
) -> Result<(Context<'call>, Arguments<'call>), Status> {
    let handle = NonNull::new(pamh).ok_or(Status::SERVICE_ERR)?;
    // SAFETY: The caller guarantees stable vector storage and strings for this callback.
    let args = unsafe { arguments(argc, argv) }?;
    let context = Context {
        handle,
        _call: PhantomData,
    };
    Ok((context, args))
}

fn argument_bytes(count: usize) -> Result<usize, Status> {
    Layout::array::<*const c_char>(count)
        .map(|layout| layout.size())
        .map_err(|_| Status::SERVICE_ERR)
}

/// # Safety
/// For a positive count with a representable extent, a non-null, aligned `argv`
/// must cover `argc` initialized pointers in one readable allocation, unchanged
/// during conversion. Each non-null element must satisfy [`CStr::from_ptr`] for `'a`.
unsafe fn arguments<'a>(argc: c_int, argv: *mut *const c_char) -> Result<Arguments<'a>, Status> {
    let count = usize::try_from(argc).map_err(|_| Status::SERVICE_ERR)?;
    if count == 0 {
        return Ok(Arguments(Vec::new()));
    }
    let bytes = argument_bytes(count)?;
    if argv.is_null() || !argv.is_aligned() || argv.addr().checked_add(bytes).is_none() {
        return Err(Status::SERVICE_ERR);
    }
    // SAFETY: The extent fits isize without address wrap. The caller supplies one
    // initialized, stable allocation at this non-null, aligned address.
    let pointers = unsafe { slice::from_raw_parts(argv, count) };
    if pointers.contains(&ptr::null()) {
        return Err(Status::SERVICE_ERR);
    }
    let strings = pointers
        .iter()
        .map(|&p| {
            // SAFETY: Every pointer is non-null and names an immutable C string for 'a.
            unsafe { CStr::from_ptr(p) }
        })
        .collect();
    Ok(Arguments(strings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counted_arguments() {
        let strings = [b"dup".as_slice(), b"", b"\xff", b"dup", b"trailing"]
            .map(|bytes| CString::new(bytes).unwrap());
        let mut argv = strings.each_ref().map(|s| s.as_ptr());
        // SAFETY: The array and all five C strings stay live and unchanged during the borrow.
        let args = unsafe { arguments(4, argv.as_mut_ptr()) }.unwrap();
        let bytes: Vec<_> = args.as_slice().iter().map(|s| s.to_bytes()).collect();
        assert_eq!(bytes, [b"dup".as_slice(), b"", b"\xff", b"dup"]);

        let misaligned = argv.as_mut_ptr().wrapping_byte_add(1);
        for vector in [ptr::null_mut(), misaligned] {
            // SAFETY: A zero count permits any vector without reading it.
            let empty = unsafe { arguments(0, vector) }.unwrap();
            assert!(empty.as_slice().is_empty());
        }
        for (count, vector) in [
            (-1, argv.as_mut_ptr()),
            (1, ptr::null_mut()),
            (1, misaligned),
        ] {
            // SAFETY: Negative counts and null or misaligned vectors require no storage.
            let rejected = unsafe { arguments(count, vector) };
            assert_eq!(rejected.err(), Some(Status::SERVICE_ERR));
        }
        for index in [0, 3] {
            let mut broken = argv;
            broken[index] = ptr::null();
            // SAFETY: All four slots are initialized; each non-null string remains live.
            let rejected = unsafe { arguments(4, broken.as_mut_ptr()) };
            assert_eq!(rejected.err(), Some(Status::SERVICE_ERR));
        }

        let width = size_of::<*const c_char>();
        let limit = isize::MAX as usize / width;
        assert_eq!(argument_bytes(limit), Ok(limit * width));
        assert_eq!(argument_bytes(limit + 1), Err(Status::SERVICE_ERR));
        assert_eq!(argument_bytes(usize::MAX), Err(Status::SERVICE_ERR));
    }

    #[test]
    fn item_snapshots() {
        assert_eq!(service_value(None), Err(Error::InvalidOutput));
        assert_eq!(
            service_value(Some(CString::default())),
            Ok(CString::default())
        );

        let mut slot = MaybeUninit::new(ptr::null::<c_void>());
        // SAFETY: The success slot holds an initialized null pointer.
        let user_result = unsafe { snapshot(0, &slot) };
        assert_eq!(user_result, Ok(None)); // successful lookup with a null user

        let original = CString::new(b"\xff").unwrap();
        slot.write(original.as_ptr().cast());
        // SAFETY: The initialized pointer names a live, immutable C string until the copy returns.
        let owned = unsafe { snapshot(0, &slot) }.unwrap();
        drop(original);
        let replacement = CString::default();
        slot.write(replacement.as_ptr().cast());
        // SAFETY: The replacement is a live C string with just its terminator.
        let empty = unsafe { snapshot(0, &slot) };
        assert_eq!(empty, Ok(Some(CString::default())));
        assert_eq!(service_value(owned).unwrap().as_bytes(), b"\xff");

        let unspecified = MaybeUninit::<*const c_void>::uninit();
        // SAFETY: Permission denial makes no initialization promise for the output.
        let failed_lookup = unsafe { snapshot(6, &unspecified) };
        assert_eq!(failed_lookup, Err(Error::Pam(Status::PERM_DENIED)));
        // SAFETY: An unknown status also leaves the output unspecified.
        let unknown_lookup = unsafe { snapshot(99, &unspecified) };
        assert_eq!(unknown_lookup, Err(Error::UnknownStatus(99)));
    }
}
