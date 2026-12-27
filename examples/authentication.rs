// SPDX-License-Identifier: MIT OR Apache-2.0
//! Simulate a verifier that needs interaction but is unavailable.

use pamlume::{
    export_module, Arguments, AuthFlags, Authentication, Context, CredentialFlags,
    CredentialOperation, Status,
};

struct Offline;

impl Authentication for Offline {
    fn authenticate(_: &mut Context<'_>, flags: AuthFlags, _: Arguments<'_>) -> Status {
        if flags.silent() {
            Status::AUTH_ERR
        } else {
            Status::AUTHINFO_UNAVAIL
        }
    }

    fn set_credentials(_: &mut Context<'_>, flags: CredentialFlags, _: Arguments<'_>) -> Status {
        match flags.operation() {
            CredentialOperation::Delete => Status::IGNORE,
            CredentialOperation::Establish
            | CredentialOperation::Reinitialize
            | CredentialOperation::Refresh => Status::CRED_UNAVAIL,
        }
    }
}

export_module!(Offline: Authentication);
