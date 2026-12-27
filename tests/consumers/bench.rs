// SPDX-License-Identifier: MIT OR Apache-2.0
//! The same downstream consumer is built against both Pamlume commits.

use pamlume::{
    Arguments, AuthFlags, Authentication, Context, CredentialFlags, Status, UserAcquisition,
};

struct Deny;

impl Authentication for Deny {
    fn authenticate(ctx: &mut Context<'_>, _: AuthFlags, args: Arguments<'_>) -> Status {
        if args.as_slice().is_empty() {
            return Status::PERM_DENIED;
        }
        match ctx.acquire_user(Some(c"Probe: ")) {
            Ok(UserAcquisition::Silent) => Status::AUTHINFO_UNAVAIL,
            Ok(UserAcquisition::Name(name)) if name.as_c_str() == c"probe-user" => {
                Status::PERM_DENIED
            }
            Ok(UserAcquisition::Pending | UserAcquisition::Name(_)) | Err(_) => Status::SERVICE_ERR,
        }
    }

    fn set_credentials(_: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> Status {
        Status::CRED_UNAVAIL
    }
}

pamlume::export_module!(Deny: Authentication);
