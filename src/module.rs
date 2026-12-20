// SPDX-License-Identifier: GPL-3.0-or-later

use crate::{
    AccountFlags, Arguments, AuthFlags, Context, CredentialFlags, PasswordFlags, SessionFlags,
    Status,
};

/// Authentication and credential management.
pub trait Authentication {
    /// Return the authentication result for `pam_sm_authenticate`.
    fn authenticate(ctx: &mut Context<'_>, flags: AuthFlags, args: Arguments<'_>) -> Status;

    /// Perform the single [`CredentialFlags::operation`] requested by `pam_sm_setcred`.
    fn set_credentials(
        ctx: &mut Context<'_>,
        flags: CredentialFlags,
        args: Arguments<'_>,
    ) -> Status;
}

/// Account management.
pub trait Account {
    /// Check account eligibility for `pam_sm_acct_mgmt`.
    fn check_account(ctx: &mut Context<'_>, flags: AccountFlags, args: Arguments<'_>) -> Status;
}

/// Session management.
pub trait Session {
    /// Set up the session for `pam_sm_open_session`.
    fn open_session(ctx: &mut Context<'_>, flags: SessionFlags, args: Arguments<'_>) -> Status;

    /// Release session resources for `pam_sm_close_session`.
    fn close_session(ctx: &mut Context<'_>, flags: SessionFlags, args: Arguments<'_>) -> Status;
}

/// Authentication token management.
pub trait Password {
    /// Handle only the [`PasswordFlags::phase`] requested by `pam_sm_chauthtok`.
    fn change_token(ctx: &mut Context<'_>, flags: PasswordFlags, args: Arguments<'_>) -> Status;
}
