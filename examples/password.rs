// SPDX-License-Identifier: MIT OR Apache-2.0
//! Observe the cache without prompting, authorizing or updating an account.

use pamlume::{
    export_module, Arguments, Context, Error, Password, PasswordError, PasswordFlags,
    PasswordPhase, Status,
};

struct ReadOnly;

impl Password for ReadOnly {
    fn change_token(ctx: &mut Context<'_>, flags: PasswordFlags, _: Arguments<'_>) -> Status {
        let Ok(mut access) = ctx.password() else {
            return Status::SERVICE_ERR;
        };
        let observed = match flags.phase() {
            PasswordPhase::Preliminary => access.with_cached_old(|_| ()),
            PasswordPhase::Update => access.with_cached_new(|_| ()),
        };
        match observed {
            Err(PasswordError::Access(Error::Pam(status))) => status,
            Err(_) => Status::SERVICE_ERR,
            Ok(_) if flags.phase() == PasswordPhase::Preliminary => Status::IGNORE,
            // Even a present replacement might never have been confirmed.
            Ok(_) => Status::AUTHTOK_ERR,
        }
    }
}

export_module!(ReadOnly: Password);
