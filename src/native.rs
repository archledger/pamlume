// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{c_char, c_int, c_void};

pub(crate) enum MessageStyle {
    Info = 4,
    Error = 3,
}

pub(crate) enum StringItem {
    Service = 1,
    User = 2,
    Tty = 3,
    RemoteHost = 4,
    XDisplay = 11,
}

pub(crate) const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub(crate) const PAM_PROMPT_ECHO_ON: c_int = 2;
pub(crate) const PAM_AUTHTOK: c_int = 6;

#[link(name = "pam")]
unsafe extern "C" {
    /// # Safety
    /// Use a live, exclusive module handle and a stable NUL-terminated name.
    /// Provide a writable pointer slot. Read its borrowed result only on success.
    pub(crate) fn pam_get_data(
        pamh: *const c_void,
        name: *const c_char,
        data: *mut *const c_void,
    ) -> c_int;

    /// # Safety
    /// Use a live, exclusive module handle and a stable NUL-terminated name
    /// independent of any replaced data. On success `data` must remain valid
    /// for its matching, resident `cleanup` at replacement or transaction end.
    pub(crate) fn pam_set_data(
        pamh: *mut c_void,
        name: *const c_char,
        data: *mut c_void,
        cleanup: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int),
    ) -> c_int;

    /// # Safety
    /// `pamh` must identify a live, exclusively accessed transaction and
    /// `item` must be writable for one pointer. PAM owns the returned data.
    pub(crate) fn pam_get_item(
        pamh: *const c_void,
        item_type: c_int,
        item: *mut *const c_void,
    ) -> c_int;

    /// # Safety
    /// Use a live, exclusive authentication module handle and `PAM_AUTHTOK`.
    /// A non-null input must be a stable C string independent of the old item.
    pub(crate) fn pam_set_item(pamh: *mut c_void, item_type: c_int, item: *const c_void) -> c_int;

    /// # Safety
    /// Use a live, exclusive authentication module handle, valid conversation,
    /// `PAM_AUTHTOK` and a writable pointer slot. A non-null prompt must be
    /// a stable C string. PAM owns the result; read it only on success.
    pub(crate) fn pam_get_authtok(
        pamh: *mut c_void,
        item: c_int,
        authtok: *mut *const c_char,
        prompt: *const c_char,
    ) -> c_int;

    /// # Safety
    /// `pamh` must be live and exclusive, and `name` a readable C string.
    /// PAM owns any returned string and may invalidate it on the next write.
    pub(crate) fn pam_getenv(pamh: *mut c_void, name: *const c_char) -> *const c_char;

    /// # Safety
    /// `pamh` must be live and exclusive. `name_value` must point to a readable,
    /// NUL-terminated C string throughout the call. Keep the string unchanged
    /// and independent of storage PAM may replace.
    pub(crate) fn pam_putenv(pamh: *mut c_void, name_value: *const c_char) -> c_int;

    /// # Safety
    /// `pamh` must be live and exclusive with a valid application conversation.
    /// `user` must be writable for one PAM-owned pointer. A non-null `prompt`
    /// must be a readable, immutable C string throughout the call.
    pub(crate) fn pam_get_user(
        pamh: *mut c_void,
        user: *mut *const c_char,
        prompt: *const c_char,
    ) -> c_int;

    /// # Safety
    /// `pamh` must be live and exclusive with a valid application conversation.
    /// Use a null response for display or a writable pointer slot for input.
    /// A successful non-null input transfers a unique writable C string to
    /// the caller for disposal with free. Ignore output on failure. Use a
    /// fixed %s format with one const char pointer. Keep both strings stable.
    pub(crate) fn pam_prompt(
        pamh: *mut c_void,
        style: c_int,
        response: *mut *mut c_char,
        fmt: *const c_char,
        ...
    ) -> c_int;

    /// # Safety
    /// Use a live, exclusive module handle, `LOG_WARNING` and a fixed `%s`
    /// format with one `const char *`. Both C strings must stay readable
    /// and immutable until return.
    pub(crate) fn pam_syslog(pamh: *const c_void, priority: c_int, fmt: *const c_char, ...);
}

/// # Safety
/// Transfer the uniquely owned base of a live C allocation to free.
/// A tracked test buffer must still cover its initialized extent.
pub(crate) unsafe fn release(ptr: std::ptr::NonNull<c_char>) {
    unsafe extern "C" {
        fn free(ptr: *mut c_void);
    }
    #[cfg(test)]
    // SAFETY: The caller preserves the tracked extent until release.
    if !unsafe { probe::before_free(ptr) } {
        return;
    }
    // SAFETY: Only the exclusive owner releases the original base.
    unsafe { free(ptr.as_ptr().cast()) };
}

#[cfg(test)]
pub(crate) mod probe {
    use super::{c_char, c_void};
    use std::cell::Cell;
    use std::ffi::CStr;
    use std::ptr::NonNull;

    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
    }

    #[derive(Clone, Copy)]
    struct Allocation {
        address: usize,
        size: usize,
        releases: usize,
        cleared: usize,
    }

    thread_local! {
        static TRACKED: Cell<Option<Allocation>> = const { Cell::new(None) };
    }

    pub(crate) fn allocate(value: &CStr) -> NonNull<c_char> {
        // Never silently replace a stale observation if malloc reuses the address.
        assert!(TRACKED.get().is_none());
        let bytes = value.to_bytes_with_nul();
        let size = bytes.len();
        // SAFETY: Include one initialized sentinel beyond the terminator.
        let raw = unsafe { malloc(size + 1) }.cast::<u8>();
        let base = NonNull::new(raw.cast()).unwrap();
        // SAFETY: Fresh storage covers the independent input and the sentinel.
        unsafe {
            raw.copy_from_nonoverlapping(bytes.as_ptr(), size);
            raw.add(size).write(0xa5);
        }
        TRACKED.set(Some(Allocation {
            address: raw.addr(),
            size,
            releases: 0,
            cleared: 0,
        }));
        base
    }

    // Counts releases and fully cleared buffers with an intact sentinel.
    pub(crate) fn counts() -> (usize, usize) {
        let state = TRACKED.get().unwrap();
        (state.releases, state.cleared)
    }

    // End observation before any other allocation can reuse the address.
    pub(crate) fn finish() -> (usize, usize) {
        let state = TRACKED.take().unwrap();
        (state.releases, state.cleared)
    }

    /// Suppress a repeated release of the tracked test allocation.
    ///
    /// # Safety
    /// A tracked allocation must still cover its original initialized extent.
    pub(super) unsafe fn before_free(ptr: NonNull<c_char>) -> bool {
        TRACKED
            .try_with(|tracked| {
                let Some(mut state) = tracked
                    .get()
                    .filter(|state| state.address == ptr.as_ptr().addr())
                else {
                    return true;
                };
                state.releases = state.releases.saturating_add(1);
                if state.releases == 1 {
                    let raw = ptr.as_ptr().cast::<u8>();
                    // SAFETY: Inspect only the live tracked allocation before its first free.
                    let cleared = unsafe {
                        (0..state.size).all(|i| raw.add(i).read_volatile() == 0)
                            && raw.add(state.size).read_volatile() == 0xa5
                    };
                    state.cleared = usize::from(cleared);
                }
                tracked.set(Some(state));
                state.releases == 1
            })
            .unwrap_or(true)
    }
}
