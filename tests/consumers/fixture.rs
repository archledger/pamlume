// SPDX-License-Identifier: GPL-3.0-or-later

use super::{Arguments, Context, Status};
use std::ffi::c_void;

// SAFETY: Only the C test driver supplies this required import. It checks
// address ownership without dereferencing origin and retains no pointers.
unsafe extern "C" {
    safe fn pamlume_test_event(
        origin: *const c_void,
        op: i32,
        bits: i32,
        unknown: i32,
        silent: i32,
        detail: i32,
        args: i32,
        items: i32,
    ) -> i32;
}

struct Payload;

impl Drop for Payload {
    fn drop(&mut self) {
        panic!("fixture disposal");
    }
}

pub(super) fn event(
    ctx: &mut Context<'_>,
    args: Arguments<'_>,
    op: i32,
    bits: i32,
    unknown: i32,
    silent: bool,
    detail: i32,
) -> Status {
    let args = match args.as_slice() {
        [] => 0,
        a if a == [c"probe-first", c"", c"\xffprobe", c"probe-first"] => 1,
        _ => -1,
    };
    let items = ctx.service().as_deref() == Ok(c"pamlume-test")
        && matches!(ctx.cached_user(), Ok(Some(user)) if user.as_c_str() == c"probe-user-42");
    let action = pamlume_test_event(
        event as *const c_void,
        op,
        bits,
        unknown,
        silent.into(),
        detail,
        args,
        items.into(),
    );
    match action {
        -1 => panic!("fixture unwind"),
        -2 => std::panic::panic_any(Payload),
        0..=31 => STATUSES[action as usize],
        _ => Status::SERVICE_ERR,
    }
}

// The driver selects by index and checks each named result against the C headers.
const STATUSES: [Status; 32] = [
    Status::SUCCESS,
    Status::OPEN_ERR,
    Status::SYMBOL_ERR,
    Status::SERVICE_ERR,
    Status::SYSTEM_ERR,
    Status::BUF_ERR,
    Status::PERM_DENIED,
    Status::AUTH_ERR,
    Status::CRED_INSUFFICIENT,
    Status::AUTHINFO_UNAVAIL,
    Status::USER_UNKNOWN,
    Status::MAXTRIES,
    Status::NEW_AUTHTOK_REQD,
    Status::ACCT_EXPIRED,
    Status::SESSION_ERR,
    Status::CRED_UNAVAIL,
    Status::CRED_EXPIRED,
    Status::CRED_ERR,
    Status::NO_MODULE_DATA,
    Status::CONV_ERR,
    Status::AUTHTOK_ERR,
    Status::AUTHTOK_RECOVERY_ERR,
    Status::AUTHTOK_LOCK_BUSY,
    Status::AUTHTOK_DISABLE_AGING,
    Status::TRY_AGAIN,
    Status::IGNORE,
    Status::ABORT,
    Status::AUTHTOK_EXPIRED,
    Status::MODULE_UNKNOWN,
    Status::BAD_ITEM,
    Status::CONV_AGAIN,
    Status::INCOMPLETE,
];
