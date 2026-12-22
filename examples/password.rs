// SPDX-License-Identifier: GPL-3.0-or-later
//! Observe the requested phase without reading or changing any token.

use pamlume::{export_module, Arguments, Context, Password, PasswordFlags, PasswordPhase, Status};

struct ReadOnly;

impl Password for ReadOnly {
    fn change_token(_: &mut Context<'_>, flags: PasswordFlags, _: Arguments<'_>) -> Status {
        match flags.phase() {
            PasswordPhase::Preliminary => Status::IGNORE,
            PasswordPhase::Update => Status::AUTHTOK_ERR,
        }
    }
}

export_module!(ReadOnly: Password);
