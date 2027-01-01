// SPDX-License-Identifier: MIT OR Apache-2.0
//! Public service groups, callback types, status codes and flag conversions.

use pamlume::{
    Account, AccountFlags, Arguments, AuthFlags, Authentication, Context, CredentialFlags,
    CredentialOperation, Error, Password, PasswordFlags, PasswordPhase, Session, SessionFlags,
    Status,
};
use std::ffi::{c_char, c_int, c_void};

#[test]
fn complete_service_groups() {
    struct Module;

    impl Authentication for Module {
        fn authenticate(_: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
            Status::IGNORE
        }

        fn set_credentials(_: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> Status {
            Status::CRED_ERR
        }
    }

    impl Account for Module {
        fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
            Status::NEW_AUTHTOK_REQD
        }
    }

    impl Session for Module {
        fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
            Status::SESSION_ERR
        }

        fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
            Status::ABORT
        }
    }

    impl Password for Module {
        fn change_token(_: &mut Context<'_>, _: PasswordFlags, _: Arguments<'_>) -> Status {
            Status::INCOMPLETE
        }
    }

    type Bridge = unsafe fn(*mut c_void, c_int, c_int, *mut *const c_char) -> c_int;
    let _: [Bridge; 6] = [
        pamlume::__private::authenticate::<Module>,
        pamlume::__private::set_credentials::<Module>,
        pamlume::__private::check_account::<Module>,
        pamlume::__private::open_session::<Module>,
        pamlume::__private::close_session::<Module>,
        pamlume::__private::change_token::<Module>,
    ];
}

#[test]
fn status_round_trip() {
    assert_eq!(Status::SUCCESS.code(), 0);
    assert_eq!(const { Status::IGNORE.code() }, 25);
    assert_eq!(Status::try_from(31), Ok(Status::INCOMPLETE));
    for (code, status) in [
        (0, Status::SUCCESS),
        (1, Status::OPEN_ERR),
        (2, Status::SYMBOL_ERR),
        (3, Status::SERVICE_ERR),
        (4, Status::SYSTEM_ERR),
        (5, Status::BUF_ERR),
        (6, Status::PERM_DENIED),
        (7, Status::AUTH_ERR),
        (8, Status::CRED_INSUFFICIENT),
        (9, Status::AUTHINFO_UNAVAIL),
        (10, Status::USER_UNKNOWN),
        (11, Status::MAXTRIES),
        (12, Status::NEW_AUTHTOK_REQD),
        (13, Status::ACCT_EXPIRED),
        (14, Status::SESSION_ERR),
        (15, Status::CRED_UNAVAIL),
        (16, Status::CRED_EXPIRED),
        (17, Status::CRED_ERR),
        (18, Status::NO_MODULE_DATA),
        (19, Status::CONV_ERR),
        (20, Status::AUTHTOK_ERR),
        (21, Status::AUTHTOK_RECOVERY_ERR),
        (22, Status::AUTHTOK_LOCK_BUSY),
        (23, Status::AUTHTOK_DISABLE_AGING),
        (24, Status::TRY_AGAIN),
        (25, Status::IGNORE),
        (26, Status::ABORT),
        (27, Status::AUTHTOK_EXPIRED),
        (28, Status::MODULE_UNKNOWN),
        (29, Status::BAD_ITEM),
        (30, Status::CONV_AGAIN),
        (31, Status::INCOMPLETE),
    ] {
        assert_eq!(Status::try_from(code), Ok(status));
        assert_eq!(status.code(), code);
    }
    for n in [-1, 32, i32::MAX] {
        assert_eq!(Status::try_from(n), Err(Error::UnknownStatus(n)));
    }
    for n in [i32::MIN, i32::MIN | 25, 0x8000, 0x4000_0000] {
        assert_eq!(Status::try_from(n), Err(Error::UnknownStatus(n)));
    }
}

#[test]
fn operation_flags() {
    assert_eq!(CredentialFlags::try_from(0x8000), Err(Status::CRED_ERR));
    assert_eq!(CredentialFlags::try_from(0x8006), Err(Status::CRED_ERR));
    assert_eq!(PasswordFlags::try_from(0x6000), Err(Status::SERVICE_ERR));
    assert_eq!(PasswordFlags::try_from(0x0020), Err(Status::SERVICE_ERR));

    let operations = [
        (0x0002, CredentialOperation::Establish),
        (0x0004, CredentialOperation::Delete),
        (0x0008, CredentialOperation::Reinitialize),
        (0x0010, CredentialOperation::Refresh),
    ];
    let phases = [
        (0x4000, PasswordPhase::Preliminary),
        (0x2000, PasswordPhase::Update),
    ];

    for high in [0, 0x4000_0000, i32::MIN, !0xffff] {
        for low in 0..=0xffff {
            let input = high | low;
            let silent = low & 0x8000 != 0;
            let disallow_null = low & 1 != 0;

            let auth = AuthFlags::from(input);
            assert_eq!(auth.bits(), input);
            assert_eq!(auth.unknown_bits(), input & !0x8001);
            assert_eq!(auth.silent(), silent);
            assert_eq!(auth.disallow_null_token(), disallow_null);

            let account = AccountFlags::from(input);
            assert_eq!(account.bits(), input);
            assert_eq!(account.unknown_bits(), input & !0x8001);
            assert_eq!(account.silent(), silent);
            assert_eq!(account.disallow_null_token(), disallow_null);

            let session = SessionFlags::from(input);
            assert_eq!(session.bits(), input);
            assert_eq!(session.unknown_bits(), input & !0x8000);
            assert_eq!(session.silent(), silent);

            let credential = CredentialFlags::try_from(input);
            if let Some(&(_, operation)) = operations.iter().find(|(bit, _)| *bit == low & 0x001e) {
                let flags = credential.unwrap();
                assert_eq!(flags.bits(), input);
                assert_eq!(flags.unknown_bits(), input & !0x801e);
                assert_eq!(flags.silent(), silent);
                assert_eq!(flags.operation(), operation);
            } else {
                assert_eq!(credential, Err(Status::CRED_ERR), "{input:#x}");
            }

            let password = PasswordFlags::try_from(input);
            if let Some(&(_, phase)) = phases.iter().find(|(bit, _)| *bit == low & 0x6000) {
                let flags = password.unwrap();
                assert_eq!(flags.bits(), input);
                assert_eq!(flags.unknown_bits(), input & !0xe020);
                assert_eq!(flags.silent(), silent);
                assert_eq!(flags.phase(), phase);
                assert_eq!(flags.expired_only(), low & 0x0020 != 0);
            } else {
                assert_eq!(password, Err(Status::SERVICE_ERR), "{input:#x}");
            }
        }
    }
}

#[test]
fn password_capability_signatures() {
    use pamlume::{
        NewPassword, OldPassword, PasswordAccess, PasswordError, TokenAcquisition, TokenError,
    };
    fn check(ctx: &mut Context<'_>) {
        let access: Result<PasswordAccess<'_>, TokenError> = ctx.password();
        let mut access = access.unwrap();
        let old = |value: OldPassword<'_>| value.expose_bytes().len();
        let new = |value: NewPassword<'_>| value.expose_bytes().len();
        let _: Result<Option<usize>, PasswordError> = access.with_cached_old(old);
        let _: Result<Option<usize>, PasswordError> = access.with_cached_new(new);
        let _: Result<TokenAcquisition<usize>, PasswordError> = access.acquire_old(None, old);
        let _: Result<TokenAcquisition<usize>, PasswordError> = access.acquire_new(Some(c""), new);
    }
    let _: fn(&mut Context<'_>) = check;
}
