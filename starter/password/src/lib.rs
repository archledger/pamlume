// SPDX-License-Identifier: MIT OR Apache-2.0
//! A password phase demo for offline tests and static inspection. Do not install it.

use pamlume::{export_module, Arguments, Context, Password, PasswordFlags, PasswordPhase, Status};

struct PasswordDemo;

fn decide(flags: PasswordFlags) -> Status {
    match flags.phase() {
        // The demo abstains from the readiness check.
        PasswordPhase::Preliminary => Status::IGNORE,
        // It never changes a password, so it cannot report a successful update.
        PasswordPhase::Update => Status::AUTHTOK_ERR,
    }
}

impl Password for PasswordDemo {
    fn change_token(_: &mut Context<'_>, flags: PasswordFlags, _: Arguments<'_>) -> Status {
        decide(flags)
    }
}

export_module!(PasswordDemo: Password);

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_int;

    // Linux-PAM constants from pam_modules.h and _pam_types.h.
    const PAM_PRELIM_CHECK: c_int = 0x4000;
    const PAM_UPDATE_AUTHTOK: c_int = 0x2000;
    const PAM_SILENT: c_int = 0x8000;
    const PAM_CHANGE_EXPIRED_AUTHTOK: c_int = 0x0020;
    const UNKNOWN: c_int = 0x10000;

    #[test]
    fn preliminary_abstains() {
        let flags = PasswordFlags::try_from(PAM_PRELIM_CHECK).unwrap();
        assert_eq!(decide(flags), Status::IGNORE);
    }

    #[test]
    fn update_reports_no_change() {
        let flags = PasswordFlags::try_from(PAM_UPDATE_AUTHTOK).unwrap();
        assert_eq!(decide(flags), Status::AUTHTOK_ERR);
    }

    #[test]
    fn modifiers_are_preserved_without_changing_the_decision() {
        for (phase, expected) in [
            (PAM_PRELIM_CHECK, Status::IGNORE),
            (PAM_UPDATE_AUTHTOK, Status::AUTHTOK_ERR),
        ] {
            for modifier in [PAM_SILENT, PAM_CHANGE_EXPIRED_AUTHTOK, UNKNOWN] {
                let flags = PasswordFlags::try_from(phase | modifier).unwrap();
                assert_eq!(flags.silent(), modifier == PAM_SILENT);
                assert_eq!(flags.expired_only(), modifier == PAM_CHANGE_EXPIRED_AUTHTOK);
                assert_eq!(flags.unknown_bits(), modifier & UNKNOWN);
                assert_eq!(flags.bits(), phase | modifier);
                assert_eq!(decide(flags), expected);
            }
        }
    }

    #[test]
    fn exactly_one_phase_is_required() {
        for bits in [0, PAM_PRELIM_CHECK | PAM_UPDATE_AUTHTOK] {
            assert_eq!(PasswordFlags::try_from(bits), Err(Status::SERVICE_ERR));
        }
    }
}
