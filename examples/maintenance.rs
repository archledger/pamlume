// SPDX-License-Identifier: MIT OR Apache-2.0
//! Simulate a maintenance window for account checks and session starts.

use pamlume::{
    export_module, Account, AccountFlags, Arguments, Context, Session, SessionFlags, Status,
};
use std::ffi::CStr;

struct Maintenance;

enum Operation {
    CheckAccount,
    OpenSession,
    CloseSession,
}

fn policy(operation: Operation, args: &[&CStr]) -> Status {
    let denial = match operation {
        Operation::CheckAccount => Status::PERM_DENIED,
        Operation::OpenSession => Status::SESSION_ERR,
        // This module never allocates session resources.
        Operation::CloseSession => return Status::IGNORE,
    };
    match args {
        [] => Status::IGNORE,
        [arg] if *arg == c"maintenance" => denial,
        _ => Status::SERVICE_ERR,
    }
}

impl Account for Maintenance {
    fn check_account(_: &mut Context<'_>, _: AccountFlags, args: Arguments<'_>) -> Status {
        policy(Operation::CheckAccount, args.as_slice())
    }
}

impl Session for Maintenance {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, args: Arguments<'_>) -> Status {
        policy(Operation::OpenSession, args.as_slice())
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, args: Arguments<'_>) -> Status {
        policy(Operation::CloseSession, args.as_slice())
    }
}

export_module!(Maintenance: Account, Session);

#[cfg(test)]
mod tests {
    use super::{policy, Operation::*, Status};

    #[test]
    fn no_arguments_defer() {
        assert_eq!(policy(CheckAccount, &[]), Status::IGNORE);
        assert_eq!(policy(OpenSession, &[]), Status::IGNORE);
        assert_eq!(policy(CloseSession, &[]), Status::IGNORE);
    }

    #[test]
    fn maintenance_denies_access_but_leaves_close_alone() {
        let args = &[c"maintenance"];
        assert_eq!(policy(CheckAccount, args), Status::PERM_DENIED);
        assert_eq!(policy(OpenSession, args), Status::SESSION_ERR);
        assert_eq!(policy(CloseSession, args), Status::IGNORE);
    }

    #[test]
    fn malformed_arguments_fail_only_on_check_and_open() {
        for args in [
            &[c"unknown"][..],
            &[c"Maintenance"],
            &[c"maintenance "],
            &[c""],
            &[c"\xff"],
            &[c"maintenance", c"extra"],
            &[c"maintenance", c"maintenance"],
        ] {
            assert_eq!(policy(CheckAccount, args), Status::SERVICE_ERR);
            assert_eq!(policy(OpenSession, args), Status::SERVICE_ERR);
            assert_eq!(policy(CloseSession, args), Status::IGNORE);
        }
    }
}
