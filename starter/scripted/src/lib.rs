// SPDX-License-Identifier: MIT OR Apache-2.0
//! Synthetic tests only. This demo never verifies an identity or grants access.

use pamlume::{
    export_module, Arguments, AuthFlags, Authentication, Context, CredentialFlags,
    CredentialOperation, DisplaySink, MessageOutcome, Status, UserAcquisition, UserSource,
};
use std::ffi::CStr;

struct ScriptedDemo;

fn authentication_status(source: &mut (impl UserSource + DisplaySink), args: &[&CStr]) -> Status {
    if args == [c"notice"] {
        return match source.info(c"Demo access is unavailable.") {
            Ok(MessageOutcome::Pending) => Status::INCOMPLETE,
            Ok(MessageOutcome::Accepted | MessageOutcome::Silent) => Status::AUTH_ERR,
            Err(_) => Status::SERVICE_ERR,
        };
    }

    match source.acquire_user(Some(c"Demo user: ")) {
        Ok(UserAcquisition::Pending) => Status::INCOMPLETE,
        Ok(UserAcquisition::Name(_) | UserAcquisition::Silent) => Status::AUTH_ERR,
        Err(_) => Status::SERVICE_ERR,
    }
}

fn credential_status(operation: CredentialOperation) -> Status {
    match operation {
        CredentialOperation::Delete => Status::IGNORE,
        CredentialOperation::Establish
        | CredentialOperation::Reinitialize
        | CredentialOperation::Refresh => Status::CRED_UNAVAIL,
    }
}

impl Authentication for ScriptedDemo {
    fn authenticate(context: &mut Context<'_>, _: AuthFlags, args: Arguments<'_>) -> Status {
        authentication_status(context, args.as_slice())
    }

    fn set_credentials(_: &mut Context<'_>, flags: CredentialFlags, _: Arguments<'_>) -> Status {
        credential_status(flags.operation())
    }
}

export_module!(ScriptedDemo: Authentication);

#[cfg(test)]
mod tests {
    use super::{authentication_status, credential_status};
    use pamlume::{
        test_support::{Script, Step},
        CredentialOperation::*,
        Error, MessageOutcome, Status,
        UserAcquisition::{Name, Pending, Silent},
    };

    #[test]
    fn pending_notice_waits_for_each_resume() {
        let script = Script::new_with_display_text(
            [
                Step::Info(Ok(MessageOutcome::Pending)),
                Step::Info(Ok(MessageOutcome::Pending)),
                Step::Info(Ok(MessageOutcome::Accepted)),
            ],
            [c"Demo access is unavailable."; 3],
        )
        .with_step_numbers();
        script.run(|script| {
            let args = &[c"notice"];
            assert_eq!(authentication_status(script, args), Status::INCOMPLETE);
            assert_eq!(script.calls(), 1);
            assert_eq!(authentication_status(script, args), Status::INCOMPLETE);
            assert_eq!(script.calls(), 2);
            assert_eq!(authentication_status(script, args), Status::AUTH_ERR);
        });
    }

    #[test]
    fn completed_notices_deny_and_errors_never_resume() {
        for (result, expected) in [
            (Ok(MessageOutcome::Accepted), Status::AUTH_ERR),
            (Ok(MessageOutcome::Silent), Status::AUTH_ERR),
            (Err(Error::Pam(Status::INCOMPLETE)), Status::SERVICE_ERR),
            (Err(Error::Pam(Status::CONV_ERR)), Status::SERVICE_ERR),
            (Err(Error::UnknownStatus(99)), Status::SERVICE_ERR),
        ] {
            let script = Script::new_with_display_text(
                [Step::Info(result)],
                [c"Demo access is unavailable."],
            );
            let status = script.run(|script| authentication_status(script, &[c"notice"]));
            assert_eq!(status, expected);
        }
    }

    #[test]
    fn only_one_exact_notice_argument_skips_user_lookup() {
        for args in [
            &[c"Notice"][..],
            &[c"notice="],
            &[c"notice\xff"],
            &[c"notice", c"notice"],
            &[c"notice", c"extra"],
            &[c"extra", c"notice"],
        ] {
            let script = Script::new([Step::User(Some(c"Demo user: "), Ok(Silent))]);
            let status = script.run(|script| authentication_status(script, args));
            assert_eq!(status, Status::AUTH_ERR);
        }
    }

    #[test]
    fn pending_waits_for_the_next_invocation() {
        let prompt = Some(c"Demo user: ");
        for (resumed, expected) in [
            (Ok(Name(c"demo".to_owned())), Status::AUTH_ERR),
            (Err(Error::Pam(Status::INCOMPLETE)), Status::SERVICE_ERR),
        ] {
            let script =
                Script::new([Step::User(prompt, Ok(Pending)), Step::User(prompt, resumed)]);
            script.run(|script| {
                assert_eq!(authentication_status(script, &[]), Status::INCOMPLETE);
                assert_eq!(script.calls(), 1);
                assert_eq!(authentication_status(script, &[]), expected);
            });
        }
    }

    #[test]
    fn silent_cache_misses_and_unverified_names_are_denied() {
        for outcome in [Silent, Name(c"".to_owned()), Name(c"\xff".to_owned())] {
            let script = Script::new([Step::User(Some(c"Demo user: "), Ok(outcome))]);
            let status = script.run(|script| authentication_status(script, &[]));
            assert_eq!(status, Status::AUTH_ERR);
        }
    }

    #[test]
    fn errors_never_request_resumption() {
        for error in [
            Error::Pam(Status::INCOMPLETE),
            Error::Pam(Status::CONV_ERR),
            Error::UnknownStatus(99),
        ] {
            let script = Script::new([Step::User(Some(c"Demo user: "), Err(error))]);
            let status = script.run(|script| authentication_status(script, &[]));
            assert_eq!(status, Status::SERVICE_ERR);
        }
    }

    #[test]
    fn only_credential_deletion_defers() {
        assert_eq!(credential_status(Delete), Status::IGNORE);
        for operation in [Establish, Reinitialize, Refresh] {
            assert_eq!(credential_status(operation), Status::CRED_UNAVAIL);
        }
    }
}
