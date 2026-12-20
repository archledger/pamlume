// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated test input only. The runner appends the selected registration.

use pamlume::{
    Account, AccountFlags, Arguments, AuthFlags, Authentication, Context, Password, PasswordFlags,
    Session, SessionFlags, Status,
};

pub struct Probe;

impl Authentication for Probe {
    fn authenticate(_: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
        Status::AUTH_ERR
    }

    fn set_credentials(
        _: &mut Context<'_>,
        _: pamlume::CredentialFlags,
        _: Arguments<'_>,
    ) -> Status {
        Status::CRED_ERR
    }
}

impl Account for Probe {
    fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
        Status::PERM_DENIED
    }
}

impl Session for Probe {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }
}

impl Password for Probe {
    fn change_token(_: &mut Context<'_>, _: PasswordFlags, _: Arguments<'_>) -> Status {
        Status::AUTHTOK_ERR
    }
}
