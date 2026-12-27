// SPDX-License-Identifier: MIT OR Apache-2.0
//! Synthetic tests only. This demo never verifies an identity or grants access.

use pamlume::{
    export_module, Arguments, AuthFlags, Authentication, Context, CredentialFlags,
    CredentialOperation, Status, UserAcquisition, UserSource,
};

struct ScriptedDemo;

fn authentication_status(source: &mut impl UserSource) -> Status {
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
    fn authenticate(context: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
        authentication_status(context)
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
        Error, Status,
        UserAcquisition::{Name, Pending, Silent},
    };

    #[test]
    fn pending_waits_for_the_next_invocation() {
        let prompt = Some(c"Demo user: ");
        let mut script = Script::new([
            Step::User(prompt, Ok(Pending)),
            Step::User(prompt, Ok(Name(c"demo".to_owned()))),
        ]);
        assert_eq!(authentication_status(&mut script), Status::INCOMPLETE);
        assert_eq!(script.calls(), 1);
        assert_eq!(authentication_status(&mut script), Status::AUTH_ERR);
        script.finish();
    }

    #[test]
    fn silent_cache_misses_and_unverified_names_are_denied() {
        for outcome in [Silent, Name(c"".to_owned()), Name(c"\xff".to_owned())] {
            let mut script = Script::new([Step::User(Some(c"Demo user: "), Ok(outcome))]);
            assert_eq!(authentication_status(&mut script), Status::AUTH_ERR);
            script.finish();
        }
    }

    #[test]
    fn errors_never_request_resumption() {
        for error in [
            Error::Pam(Status::INCOMPLETE),
            Error::Pam(Status::CONV_ERR),
            Error::UnknownStatus(99),
        ] {
            let mut script = Script::new([Step::User(Some(c"Demo user: "), Err(error))]);
            assert_eq!(authentication_status(&mut script), Status::SERVICE_ERR);
            script.finish();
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
