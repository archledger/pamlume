// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reject a synthetic suspended account without prompting for a name.

use pamlume::{export_module, Account, AccountFlags, Arguments, Context, Status};

struct Suspension;

impl Account for Suspension {
    fn check_account(ctx: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
        match ctx.cached_user() {
            Ok(Some(name)) if name.as_c_str() == c"demo-suspended" => Status::PERM_DENIED,
            Ok(Some(_)) => Status::IGNORE,
            Ok(None) => Status::USER_UNKNOWN,
            Err(_) => Status::SERVICE_ERR,
        }
    }
}

export_module!(Suspension: Account);
