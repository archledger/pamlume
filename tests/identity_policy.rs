// SPDX-License-Identifier: MIT OR Apache-2.0
//! Two downstream policies exercised with owned, synthetic item values.

use pamlume::{
    export_module, Account, AccountFlags, Arguments, Context, Error, Session, SessionFlags, Status,
};
use std::ffi::CString;

struct IdentityInputs {
    target: Result<Option<CString>, Error>,
    requester: Result<Option<CString>, Error>,
}

impl IdentityInputs {
    fn read(ctx: &mut Context<'_>) -> Self {
        // Each field reflects its item at the time of its own read.
        Self {
            target: ctx.cached_user(),
            requester: ctx.requesting_user(),
        }
    }
}

fn lookup_failure(error: &Error) -> Status {
    match error {
        Error::Pam(Status::BUF_ERR) => Status::BUF_ERR,
        _ => Status::SERVICE_ERR,
    }
}

fn account_policy(inputs: &IdentityInputs) -> Status {
    match (&inputs.target, &inputs.requester) {
        (Err(error), _) | (_, Err(error)) => lookup_failure(error),
        (Ok(None), _) => Status::USER_UNKNOWN,
        (Ok(Some(target)), Ok(requester)) => {
            if target.as_c_str() == c""
                || target.as_c_str() == c"suspended"
                || requester.as_deref() == Some(c"")
                || requester.as_deref() == Some(c"listed\xff")
            {
                Status::PERM_DENIED
            } else {
                Status::IGNORE
            }
        }
    }
}

fn session_policy(inputs: &IdentityInputs) -> Status {
    match (&inputs.target, &inputs.requester) {
        (Err(error), _) | (_, Err(error)) => lookup_failure(error),
        (Ok(None), _) => Status::SESSION_ERR,
        (Ok(Some(target)), Ok(requester)) => {
            if target.as_c_str() == c""
                || target.as_c_str() == c"maintenance"
                || requester.as_deref() == Some(c"")
            {
                Status::SESSION_ERR
            } else {
                Status::IGNORE
            }
        }
    }
}

struct Example;

impl Account for Example {
    fn check_account(ctx: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
        account_policy(&IdentityInputs::read(ctx))
    }
}

impl Session for Example {
    fn open_session(ctx: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        session_policy(&IdentityInputs::read(ctx))
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        // This module holds no session resources.
        Status::IGNORE
    }
}

export_module!(Example: Account, Session);

#[test]
fn each_policy_uses_the_intended_role_and_exact_bytes() {
    let ordinary = Some(c"ordinary");
    let suspended = Some(c"suspended");
    let maintenance = Some(c"maintenance");
    let listed = Some(c"listed\xff");
    let near_match = Some(c"listed\xfe");
    let deny = Status::PERM_DENIED;
    let block = Status::SESSION_ERR;
    let defer = Status::IGNORE;

    for (case, target, requester, account, session) in [
        ("ordinary pair", ordinary, ordinary, defer, defer),
        ("suspended target", suspended, ordinary, deny, defer),
        ("both listed", suspended, listed, deny, defer),
        ("listed requester", ordinary, listed, deny, defer),
        ("swapped roles", listed, ordinary, defer, defer),
        ("distinct final byte", ordinary, near_match, defer, defer),
        ("maintenance target", maintenance, ordinary, defer, block),
        ("both policies apply", maintenance, listed, deny, block),
        (
            "missing target",
            None,
            ordinary,
            Status::USER_UNKNOWN,
            block,
        ),
        ("empty target", Some(c""), ordinary, deny, block),
        ("missing requester", ordinary, None, defer, defer),
        ("empty requester", ordinary, Some(c""), deny, block),
    ] {
        let inputs = IdentityInputs {
            target: Ok(target.map(ToOwned::to_owned)),
            requester: Ok(requester.map(ToOwned::to_owned)),
        };
        assert_eq!(account_policy(&inputs), account, "account, {case}");
        assert_eq!(session_policy(&inputs), session, "session, {case}");
    }
}

#[test]
fn lookup_errors_precede_content_and_target_errors_come_first() {
    let buffer = Error::Pam(Status::BUF_ERR);
    let unknown = Error::UnknownStatus(-1);
    let service = Status::SERVICE_ERR;
    let suspended = Ok(Some(c"suspended".to_owned()));
    let maintenance = Ok(Some(c"maintenance".to_owned()));
    let unexpected = Err(Error::Pam(Status::IGNORE));
    let success = Err(Error::Pam(Status::SUCCESS));

    for (case, target, requester, expected) in [
        (
            "target error first",
            Err(buffer),
            Err(unknown),
            Status::BUF_ERR,
        ),
        ("reversed errors", Err(unknown), Err(buffer), service),
        ("suspended target", suspended, Err(buffer), Status::BUF_ERR),
        (
            "maintenance target",
            maintenance,
            Err(buffer),
            Status::BUF_ERR,
        ),
        ("unexpected status", Ok(None), unexpected, service),
        ("success as error", success, Ok(None), service),
        (
            "invalid output",
            Ok(None),
            Err(Error::InvalidOutput),
            service,
        ),
    ] {
        let inputs = IdentityInputs { target, requester };
        assert_eq!(account_policy(&inputs), expected, "account, {case}");
        assert_eq!(session_policy(&inputs), expected, "session, {case}");
    }
}

#[test]
fn alternating_owned_inputs_preserves_each_decision() {
    let a = IdentityInputs {
        target: Ok(Some(c"suspended".to_owned())),
        requester: Ok(None),
    };
    let b = IdentityInputs {
        target: Ok(Some(c"maintenance".to_owned())),
        requester: Ok(None),
    };
    for (inputs, account, session) in [
        (&a, Status::PERM_DENIED, Status::IGNORE),
        (&b, Status::IGNORE, Status::SESSION_ERR),
        (&a, Status::PERM_DENIED, Status::IGNORE),
    ] {
        assert_eq!(account_policy(inputs), account);
        assert_eq!(session_policy(inputs), session);
    }
}
