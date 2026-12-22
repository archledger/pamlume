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
    /// Use a display-only style, null `response` and a fixed `%s` format with
    /// one `const char *`. Both strings must stay readable and immutable until return.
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
