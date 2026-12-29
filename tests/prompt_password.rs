// SPDX-License-Identifier: MIT OR Apache-2.0
//! A downstream module with no verifier or account writer. Only its policy runs here.

use std::ffi::CStr;

use pamlume::{
    export_module, Arguments, AuthFlags, Authentication, Context, CredentialFlags, Echo, Error,
    Password, PasswordError, PasswordFlags, PasswordPhase, PromptOutcome, Status, TokenAcquisition,
};

struct Example;

fn label_status(result: Result<PromptOutcome<usize>, Error>) -> Status {
    match result {
        Ok(PromptOutcome::Silent) => Status::AUTHINFO_UNAVAIL,
        Ok(PromptOutcome::Pending) => Status::INCOMPLETE,
        Ok(PromptOutcome::Reply(0)) => Status::AUTH_ERR,
        Ok(PromptOutcome::Reply(_)) => Status::CRED_INSUFFICIENT,
        Err(Error::Pam(status @ (Status::CONV_ERR | Status::ABORT))) => status,
        Err(_) => Status::SERVICE_ERR,
    }
}

fn request_label(
    prompt: impl FnOnce(Echo, &CStr, fn(&[u8]) -> usize) -> Result<PromptOutcome<usize>, Error>,
) -> Status {
    label_status(prompt(Echo::On, c"Session label? ", <[u8]>::len))
}

impl Authentication for Example {
    fn authenticate(ctx: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
        // On re-entry, repeat only this prompt with the same text and echo style.
        request_label(|echo, message, read| {
            ctx.prompt(echo, message, |reply| read(reply.expose_bytes()))
        })
    }

    fn set_credentials(_: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> Status {
        Status::CRED_UNAVAIL
    }
}

fn password_status(
    phase: PasswordPhase,
    result: Result<TokenAcquisition<()>, PasswordError>,
) -> Status {
    use PasswordPhase::{Preliminary, Update};
    use TokenAcquisition::{Available, Silent};

    match (phase, result) {
        (Preliminary, Ok(Silent)) => Status::AUTHTOK_RECOVERY_ERR,
        (Preliminary, Ok(Available(()))) => Status::IGNORE,
        (Update, Ok(Silent)) => Status::AUTHTOK_ERR,
        (Update, Ok(Available(()))) => Status::PERM_DENIED,
        (
            _,
            Err(PasswordError::Access(Error::Pam(
                status @ (Status::AUTHTOK_ERR | Status::TRY_AGAIN | Status::ABORT),
            ))),
        ) => status,
        (_, Err(_)) => Status::SERVICE_ERR,
    }
}

impl Password for Example {
    fn change_token(ctx: &mut Context<'_>, flags: PasswordFlags, _: Arguments<'_>) -> Status {
        let Ok(mut access) = ctx.password() else {
            return Status::SERVICE_ERR;
        };
        let result = match flags.phase() {
            PasswordPhase::Preliminary => access.acquire_old(None, |_| ()),
            PasswordPhase::Update => access.acquire_new(None, |_| ()),
        };
        password_status(flags.phase(), result)
    }
}

export_module!(Example: Authentication, Password);

#[test]
fn replay_pending_label_prompt() {
    let mut requests = 0;
    let check_request = |echo, message: &CStr| {
        assert_eq!(echo, Echo::On);
        assert!(message == c"Session label? ", "unexpected label prompt");
    };

    let pending = request_label(|echo, message, _| {
        requests += 1;
        check_request(echo, message);
        Ok(PromptOutcome::Pending)
    });
    assert_eq!(requests, 1);
    assert_eq!(pending, Status::INCOMPLETE);

    let resumed = request_label(|echo, message, read| {
        requests += 1;
        check_request(echo, message);
        let length = read(&[0xff, 0x61, 0x62]);
        assert_eq!(length, 3);
        Ok(PromptOutcome::Reply(length))
    });
    assert_eq!(requests, 2);
    assert_eq!(resumed, Status::CRED_INSUFFICIENT);
}

#[test]
fn empty_silent_and_failed_label_requests() {
    let mut requests = 0;
    let empty = request_label(|_, _, read| {
        requests += 1;
        Ok(PromptOutcome::Reply(read(&[])))
    });
    assert_eq!(empty, Status::AUTH_ERR);

    let silent = request_label(|_, _, _| {
        requests += 1;
        Ok(PromptOutcome::Silent)
    });
    assert_eq!(silent, Status::AUTHINFO_UNAVAIL);

    for (error, expected) in [
        (Status::CONV_ERR, Status::CONV_ERR),
        (Status::INCOMPLETE, Status::SERVICE_ERR),
    ] {
        let failed = request_label(|_, _, _| {
            requests += 1;
            Err(Error::Pam(error))
        });
        assert_eq!(failed, expected);
    }
    assert_eq!(requests, 4);
}

#[test]
fn only_pending_defers_the_label_request() {
    use PromptOutcome::{Pending, Reply, Silent};

    assert_eq!(label_status(Ok(Silent)), Status::AUTHINFO_UNAVAIL);
    assert_eq!(label_status(Ok(Pending)), Status::INCOMPLETE);
    assert_eq!(label_status(Ok(Reply(0))), Status::AUTH_ERR);
    assert_eq!(label_status(Ok(Reply(1))), Status::CRED_INSUFFICIENT);
}

#[test]
fn a_raw_incomplete_error_is_not_pending_input() {
    for status in [Status::CONV_ERR, Status::ABORT] {
        assert_eq!(label_status(Err(Error::Pam(status))), status);
    }
    for error in [
        Error::Pam(Status::INCOMPLETE),
        Error::InvalidOutput,
        Error::UnknownStatus(-1),
    ] {
        assert_eq!(label_status(Err(error)), Status::SERVICE_ERR);
    }
}

#[test]
fn availability_neither_verifies_the_old_password_nor_confirms_the_new_one() {
    use PasswordPhase::{Preliminary, Update};
    use TokenAcquisition::{Available, Silent};

    assert_eq!(
        password_status(Preliminary, Ok(Silent)),
        Status::AUTHTOK_RECOVERY_ERR
    );
    assert_eq!(
        password_status(Preliminary, Ok(Available(()))),
        Status::IGNORE
    );
    assert_eq!(password_status(Update, Ok(Silent)), Status::AUTHTOK_ERR);
    assert_eq!(
        password_status(Update, Ok(Available(()))),
        Status::PERM_DENIED
    );
}

#[test]
fn password_failures_never_return_incomplete() {
    use PasswordError::{Access, WrongPhase};

    for phase in [PasswordPhase::Preliminary, PasswordPhase::Update] {
        for status in [Status::AUTHTOK_ERR, Status::TRY_AGAIN, Status::ABORT] {
            assert_eq!(
                password_status(phase, Err(Access(Error::Pam(status)))),
                status
            );
        }
        for error in [
            WrongPhase,
            Access(Error::InvalidOutput),
            Access(Error::Pam(Status::INCOMPLETE)),
        ] {
            assert_eq!(password_status(phase, Err(error)), Status::SERVICE_ERR);
        }
    }
}
