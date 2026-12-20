// SPDX-License-Identifier: GPL-3.0-or-later

use pamlume::{
    AccountFlags, AuthFlags, CredentialFlags, CredentialOperation, Error, PasswordFlags,
    PasswordPhase, SessionFlags, Status,
};

#[test]
fn status_round_trip() {
    assert_eq!(Status::SUCCESS.code(), 0);
    assert_eq!(Status::IGNORE.code(), 25);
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
