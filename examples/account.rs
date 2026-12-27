// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reject a synthetic suspended account without prompting for a name.

use pamlume::{export_module, Account, AccountFlags, Arguments, Context, Error, Status};
use std::ffi::CString;

struct Suspension;

fn account_status(user: Result<Option<CString>, Error>) -> Status {
    match user {
        Ok(Some(name)) if name.as_c_str() == c"demo-suspended" => Status::PERM_DENIED,
        Ok(Some(_)) => Status::IGNORE,
        Ok(None) => Status::USER_UNKNOWN,
        Err(_) => Status::SERVICE_ERR,
    }
}

impl Account for Suspension {
    fn check_account(ctx: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
        account_status(ctx.cached_user())
    }
}

export_module!(Suspension: Account);

#[cfg(test)]
mod tests {
    use super::{account_status, Error, Status};

    #[test]
    fn only_the_exact_suspended_name_is_denied() {
        let suspended = c"demo-suspended".to_owned();
        assert_eq!(account_status(Ok(Some(suspended))), Status::PERM_DENIED);
        for name in [c"demo", c"", c"demo-suspended2", c"Demo-suspended", c"\xff"] {
            assert_eq!(
                account_status(Ok(Some(name.to_owned()))),
                Status::IGNORE,
                "{name:?}"
            );
        }
    }

    #[test]
    fn missing_name_returns_user_unknown() {
        assert_eq!(account_status(Ok(None)), Status::USER_UNKNOWN);
    }

    #[test]
    fn lookup_failures_return_service_err() {
        for error in [Error::Pam(Status::BAD_ITEM), Error::UnknownStatus(-1)] {
            assert_eq!(account_status(Err(error)), Status::SERVICE_ERR, "{error:?}");
        }
    }
}
