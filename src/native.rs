// SPDX-License-Identifier: MIT OR Apache-2.0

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
    RequestingUser = 8,
    XDisplay = 11,
}

pub(crate) const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub(crate) const PAM_PROMPT_ECHO_ON: c_int = 2;
pub(crate) const PAM_CONV: c_int = 5;
pub(crate) const PAM_MAX_NUM_MSG: usize = 32;
pub(crate) const PAM_MAX_MSG_SIZE: usize = 512;

#[repr(C)]
pub(crate) struct Message {
    pub(crate) style: c_int,
    pub(crate) message: *const c_char,
}

#[repr(C)]
pub(crate) struct Response {
    pub(crate) response: *mut c_char,
    pub(crate) code: c_int,
}

// Linux-PAM takes an array of message pointers and returns one contiguous
// array of responses. The callback and its data belong to the application.
pub(crate) type Conversation =
    unsafe extern "C" fn(c_int, *mut *const Message, *mut *mut Response, *mut c_void) -> c_int;

#[repr(C)]
pub(crate) struct Conv {
    pub(crate) callback: Option<Conversation>,
    pub(crate) data: *mut c_void,
}

pub(crate) const PAM_AUTHTOK: c_int = 6;
pub(crate) const PAM_OLDAUTHTOK: c_int = 7;

#[cfg(test)]
pub(crate) use crate::context::item_tests::{pam_get_item, pam_get_user, pam_prompt, pam_syslog};

#[link(name = "pam")]
unsafe extern "C" {
    /// # Safety
    /// Use a live, exclusive module handle and a stable NUL-terminated name.
    /// Provide a writable pointer slot. Read its borrowed result only on success.
    #[cfg(not(test))]
    pub(crate) fn pam_get_data(
        pamh: *const c_void,
        name: *const c_char,
        data: *mut *const c_void,
    ) -> c_int;

    /// # Safety
    /// Use a live, exclusive module handle and a stable NUL-terminated name
    /// independent of any replaced data. On success `data` must remain valid
    /// for its matching, resident `cleanup` at replacement or transaction end.
    #[cfg(not(test))]
    pub(crate) fn pam_set_data(
        pamh: *mut c_void,
        name: *const c_char,
        data: *mut c_void,
        cleanup: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int),
    ) -> c_int;

    /// # Safety
    /// `pamh` must identify a live, exclusively accessed transaction and
    /// `item` must be writable for one pointer. PAM owns the returned data.
    #[cfg(not(test))]
    pub(crate) fn pam_get_item(
        pamh: *const c_void,
        item_type: c_int,
        item: *mut *const c_void,
    ) -> c_int;

    /// # Safety
    /// Use a live, exclusive authentication module handle and `PAM_AUTHTOK`.
    /// A non-null input must be a stable C string independent of the old item.
    #[cfg(not(test))]
    pub(crate) fn pam_set_item(pamh: *mut c_void, item_type: c_int, item: *const c_void) -> c_int;

    /// # Safety
    /// Use a live, exclusive authentication or password module handle, valid
    /// conversation, `PAM_AUTHTOK` (or `PAM_OLDAUTHTOK` during password
    /// change) and a writable pointer slot. A non-null prompt must be
    /// a stable C string. PAM owns the result; read it only on success.
    #[cfg(not(test))]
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
    #[cfg(not(test))]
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
    #[cfg(not(test))]
    pub(crate) fn pam_prompt(
        pamh: *mut c_void,
        style: c_int,
        response: *mut *mut c_char,
        fmt: *const c_char,
        ...
    ) -> c_int;

    /// # Safety
    /// Use a live, exclusive module handle and only `LOG_ERR`, `LOG_WARNING`
    /// or `LOG_INFO`. Use a fixed `%s` format with one `const char *`.
    /// Both C strings must stay readable and immutable until return.
    #[cfg(not(test))]
    pub(crate) fn pam_syslog(pamh: *const c_void, priority: c_int, fmt: *const c_char, ...);
}

/// # Safety
/// Transfer the uniquely owned base of a live C allocation to free.
/// A tracked test buffer must still cover its initialized extent.
pub(crate) unsafe fn release<T>(ptr: std::ptr::NonNull<T>) {
    unsafe extern "C" {
        fn free(ptr: *mut c_void);
    }
    #[cfg(test)]
    // SAFETY: The caller preserves the tracked extent until release.
    if !unsafe { probe::before_free(ptr.cast()) } {
        return;
    }
    // SAFETY: Only the exclusive owner releases the original base.
    unsafe { free(ptr.as_ptr().cast()) };
}

#[cfg(test)]
pub(crate) mod probe {
    use super::{c_char, c_int, c_void, Response};
    use std::cell::RefCell;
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
        static TRACKED: RefCell<Vec<Allocation>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn tracked(size: usize) -> NonNull<u8> {
        // SAFETY: Include one sentinel beyond the initialized payload.
        let raw = unsafe { malloc(size + 1) }.cast::<u8>();
        let base = NonNull::new(raw).unwrap();
        // SAFETY: The fresh allocation covers both the payload and sentinel.
        unsafe {
            raw.write_bytes(0, size);
            raw.add(size).write(0xa5);
        }
        TRACKED.with_borrow_mut(|list| {
            // End the previous observation before malloc can reuse its address.
            assert!(list.iter().all(|item| item.releases == 0));
            list.push(Allocation {
                address: raw.addr(),
                size,
                releases: 0,
                cleared: 0,
            });
        });
        base
    }

    pub(crate) fn allocate(value: &CStr) -> NonNull<c_char> {
        let bytes = value.to_bytes_with_nul();
        let base = tracked(bytes.len());
        // SAFETY: Fresh storage covers the independent input.
        unsafe {
            base.as_ptr()
                .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
        };
        base.cast()
    }

    pub(crate) fn responses(slots: &[(Option<&CStr>, c_int)]) -> *mut Response {
        assert!((1..=32).contains(&slots.len()));
        let base = tracked(slots.len() * size_of::<Response>())
            .cast::<Response>()
            .as_ptr();
        for (i, &(value, code)) in slots.iter().enumerate() {
            let response = value.map_or(std::ptr::null_mut(), |s| allocate(s).as_ptr());
            // SAFETY: malloc aligned the array. Write fields individually to
            // keep padding initialized for the byte-wise observer.
            unsafe {
                (*base.add(i)).response = response;
                (*base.add(i)).code = code;
            }
        }
        base
    }

    // Count fully cleared buffers with intact sentinels.
    pub(crate) fn counts() -> (usize, usize) {
        TRACKED.with_borrow(|list| {
            assert!(!list.is_empty());
            (
                list.iter().map(|a| a.releases).sum(),
                list.iter().map(|a| a.cleared).sum(),
            )
        })
    }

    pub(crate) fn finish() -> (usize, usize) {
        let result = counts();
        TRACKED.with_borrow_mut(|list| {
            for item in list.iter() {
                assert_eq!(item.releases, 1);
            }
            list.clear();
        });
        result
    }

    /// Suppress a repeated release of the tracked test allocation.
    ///
    /// # Safety
    /// A tracked allocation must still cover its original initialized extent.
    pub(super) unsafe fn before_free(ptr: NonNull<c_char>) -> bool {
        TRACKED
            .try_with(|tracked| {
                let mut list = tracked.borrow_mut();
                let Some(state) = list
                    .iter_mut()
                    .find(|state| state.address == ptr.as_ptr().addr())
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
                state.releases == 1
            })
            .unwrap_or(true)
    }
}

#[cfg(feature = "client")]
pub(crate) mod client {
    use super::{c_char, c_int, c_void, Conv};

    pub(crate) const PAM_ESTABLISH_CRED: c_int = 0x02;
    pub(crate) const PAM_DELETE_CRED: c_int = 0x04;
    pub(crate) const PAM_CHANGE_EXPIRED_AUTHTOK: c_int = 0x20;
    pub(crate) const PAM_MAX_RESP_SIZE: usize = 512;

    // pam_appl.h, Linux-PAM 1.7.3. All operations after start require
    // exclusive use of the same live application handle until end.
    #[link(name = "pam")]
    unsafe extern "C" {
        pub(crate) fn pam_start(
            service: *const c_char,
            user: *const c_char,
            conv: *const Conv,
            out: *mut *mut c_void,
        ) -> c_int;
        pub(crate) fn pam_authenticate(handle: *mut c_void, flags: c_int) -> c_int;
        pub(crate) fn pam_acct_mgmt(handle: *mut c_void, flags: c_int) -> c_int;
        pub(crate) fn pam_chauthtok(handle: *mut c_void, flags: c_int) -> c_int;
        pub(crate) fn pam_setcred(handle: *mut c_void, flags: c_int) -> c_int;
        pub(crate) fn pam_open_session(handle: *mut c_void, flags: c_int) -> c_int;
        pub(crate) fn pam_close_session(handle: *mut c_void, flags: c_int) -> c_int;
        pub(crate) fn pam_end(handle: *mut c_void, status: c_int) -> c_int;
    }
}
