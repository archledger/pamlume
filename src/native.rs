// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{c_int, c_void};

#[link(name = "pam")]
unsafe extern "C" {
    /// # Safety
    /// `pamh` must identify a live, exclusively accessed transaction and
    /// `item` must be writable for one pointer. PAM owns the returned data.
    pub(crate) fn pam_get_item(
        pamh: *const c_void,
        item_type: c_int,
        item: *mut *const c_void,
    ) -> c_int;
}
