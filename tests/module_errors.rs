// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standard error reporting through the public module API.

use pamlume::{ConversationError, EnvError, Error, PasswordError, Status, TokenError};
use std::{error::Error as StdError, ffi::c_int, ptr};

#[test]
fn status_messages_preserve_the_variant_and_signed_code() {
    for (error, expected) in [
        (Error::Pam(Status::SUCCESS), "PAM status 0"),
        (Error::Pam(Status::INCOMPLETE), "PAM status 31"),
    ] {
        assert_eq!(error.to_string(), expected);
        assert!(error.source().is_none());
    }
    for code in [c_int::MIN, -1, 0, 32, c_int::MAX] {
        let error = Error::UnknownStatus(code);
        assert_eq!(error.to_string(), format!("unrecognized PAM status {code}"));
        assert!(error.source().is_none());
    }
}

#[test]
fn local_failures_describe_the_problem_and_end_the_chain() {
    let cases: &[(&dyn StdError, &str)] = &[
        (&Error::InvalidOutput, "PAM did not provide required output"),
        (
            &EnvError::InvalidName,
            "invalid PAM environment variable name",
        ),
        (
            &EnvError::Buffer,
            "PAM environment buffer size or allocation limit reached",
        ),
        (
            &TokenError::WrongCallback,
            "authentication token operation unavailable in this callback",
        ),
        (
            &PasswordError::WrongPhase,
            "password operation unavailable in this phase",
        ),
        (
            &ConversationError::InvalidCount,
            "conversation message count or length outside limits",
        ),
        (
            &ConversationError::InvalidResponse,
            "invalid conversation response",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), *expected);
        assert!(error.source().is_none());
    }
}

#[test]
fn wrappers_expose_the_stored_error_and_display_only_the_operation() {
    let cause = Error::UnknownStatus(-77);
    macro_rules! check {
        ($variant:path, $message:literal) => {{
            let wrapper = $variant(cause);
            let $variant(stored) = &wrapper else {
                unreachable!()
            };
            let source = wrapper.source().unwrap().downcast_ref::<Error>().unwrap();
            assert!(ptr::eq(source, stored));
            assert_eq!(source.to_string(), "unrecognized PAM status -77");
            assert!(source.source().is_none());
            assert_eq!(wrapper.to_string(), $message);
        }};
    }
    check!(EnvError::Native, "PAM environment write failed");
    check!(TokenError::Access, "authentication token access failed");
    check!(PasswordError::Access, "password token access failed");
    check!(ConversationError::Access, "conversation access failed");
}

#[test]
fn question_mark_preserves_each_concrete_error() {
    fn propagate<E: StdError + Send + Sync + 'static>(
        error: E,
    ) -> Result<(), Box<dyn StdError + Send + Sync>> {
        Err(error)?
    }
    fn check<E: StdError + PartialEq + Copy + Send + Sync + 'static>(error: E) {
        let boxed = propagate(error).unwrap_err();
        assert_eq!(boxed.downcast_ref::<E>(), Some(&error));
    }
    check(Error::InvalidOutput);
    check(EnvError::Buffer);
    check(TokenError::WrongCallback);
    check(PasswordError::WrongPhase);
    check(ConversationError::InvalidResponse);
}
