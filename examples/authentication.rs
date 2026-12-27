// SPDX-License-Identifier: MIT OR Apache-2.0
//! Simulate a verifier that needs interaction but is unavailable.

use pamlume::{
    export_module, Arguments, AuthFlags, Authentication, Context, CredentialFlags,
    CredentialOperation, Status,
};

struct Offline;

fn authentication_status(silent: bool) -> Status {
    if silent {
        Status::AUTH_ERR
    } else {
        Status::AUTHINFO_UNAVAIL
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

impl Authentication for Offline {
    fn authenticate(_: &mut Context<'_>, flags: AuthFlags, _: Arguments<'_>) -> Status {
        authentication_status(flags.silent())
    }

    fn set_credentials(_: &mut Context<'_>, flags: CredentialFlags, _: Arguments<'_>) -> Status {
        credential_status(flags.operation())
    }
}

export_module!(Offline: Authentication);

#[cfg(test)]
mod tests {
    use super::{authentication_status, credential_status, CredentialOperation::*, Status};

    #[test]
    fn silent_mode_changes_the_authentication_failure() {
        assert_eq!(authentication_status(true), Status::AUTH_ERR);
        assert_eq!(authentication_status(false), Status::AUTHINFO_UNAVAIL);
    }

    #[test]
    fn only_credential_deletion_defers() {
        assert_eq!(credential_status(Delete), Status::IGNORE);
        for operation in [Establish, Reinitialize, Refresh] {
            assert_eq!(
                credential_status(operation),
                Status::CRED_UNAVAIL,
                "{operation:?}"
            );
        }
    }
}
