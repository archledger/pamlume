// SPDX-License-Identifier: MIT OR Apache-2.0
//! A v0.1.0 consumer. Only the policy functions run, never the exported callbacks.

use pamlume::export_module as register;
use pamlume::{
    Account, AccountFlags, Arguments, AuthFlags, Authentication, Context, CredentialFlags, Error,
    MessageOutcome as Notice, Password, PasswordFlags, Session, SessionFlags, Status,
    TokenAcquisition, UserAcquisition as User,
};

struct Offline;

trait NamePrompt {
    fn prompt(&mut self) -> Result<User, Error>;
}

impl NamePrompt for Context<'_> {
    fn prompt(&mut self) -> Result<User, Error> {
        self.acquire_user(None)
    }
}

fn check_name(result: Result<User, Error>) -> Status {
    match result {
        Ok(User::Pending) => Status::INCOMPLETE,
        Ok(User::Silent) => Status::AUTHINFO_UNAVAIL,
        Ok(User::Name(name)) if name.is_empty() => Status::USER_UNKNOWN,
        Ok(User::Name(_)) => Status::AUTH_ERR,
        Err(Error::Pam(_) | Error::UnknownStatus(_) | Error::InvalidOutput) => Status::SERVICE_ERR,
    }
}

fn deny_after_notice(result: Result<Notice, Error>) -> Status {
    match result {
        Ok(Notice::Pending) => Status::INCOMPLETE,
        Ok(Notice::Accepted | Notice::Silent) => Status::PERM_DENIED,
        Err(_) => Status::SERVICE_ERR,
    }
}

impl Authentication for Offline {
    fn authenticate(ctx: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
        // The preview adds an inherent Context::prompt with a different signature.
        check_name(NamePrompt::prompt(ctx))
    }

    fn set_credentials(_: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> Status {
        Status::CRED_UNAVAIL
    }
}

impl Account for Offline {
    fn check_account(ctx: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
        deny_after_notice(ctx.error(c"Service unavailable"))
    }
}

impl Session for Offline {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::IGNORE
    }
}

impl Password for Offline {
    fn change_token(_: &mut Context<'_>, _: PasswordFlags, _: Arguments<'_>) -> Status {
        Status::AUTHTOK_ERR
    }
}

register!(Offline: Authentication, Account, Session, Password);

#[test]
fn only_pending_input_defers_authentication() {
    assert_eq!(check_name(Ok(User::Pending)), Status::INCOMPLETE);
    assert_eq!(check_name(Ok(User::Silent)), Status::AUTHINFO_UNAVAIL);
    assert_eq!(check_name(Ok(User::Name(c"".into()))), Status::USER_UNKNOWN);
    assert_eq!(check_name(Ok(User::Name(c"\xff".into()))), Status::AUTH_ERR);
    assert_eq!(
        check_name(Err(Error::Pam(Status::INCOMPLETE))),
        Status::SERVICE_ERR
    );
}

#[test]
fn accepting_a_notice_never_grants_access() {
    assert_eq!(deny_after_notice(Ok(Notice::Accepted)), Status::PERM_DENIED);
    assert_eq!(deny_after_notice(Ok(Notice::Silent)), Status::PERM_DENIED);
    assert_eq!(deny_after_notice(Ok(Notice::Pending)), Status::INCOMPLETE);
    assert_eq!(
        deny_after_notice(Err(Error::InvalidOutput)),
        Status::SERVICE_ERR
    );
}

#[test]
fn an_available_token_is_not_authentication() {
    fn decide(outcome: TokenAcquisition<()>) -> Status {
        match outcome {
            TokenAcquisition::Available(()) => Status::AUTH_ERR,
            TokenAcquisition::Silent => Status::AUTHINFO_UNAVAIL,
        }
    }
    assert_eq!(decide(TokenAcquisition::Available(())), Status::AUTH_ERR);
    assert_eq!(decide(TokenAcquisition::Silent), Status::AUTHINFO_UNAVAIL);
}
