// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    Account, AccountFlags, AuthFlags, Authentication, CredentialFlags, Password, PasswordFlags,
    Session, SessionFlags, Status,
};
use std::ffi::{c_char, c_int, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub(crate) fn guarded(f: impl FnOnce() -> Status) -> c_int {
    // Both dispatch and data cleanup consume the call once and never resume it.
    match catch_unwind(AssertUnwindSafe(|| f().code())) {
        Ok(code) => code,
        Err(payload) => {
            // The first unwind has ended. Disposal can start a separate unwind.
            if let Err(second) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                // Leak this payload to avoid running another arbitrary destructor.
                std::mem::forget(second);
            }
            Status::SYSTEM_ERR.code()
        }
    }
}

macro_rules! bridge {
    (@callback change_token, $flags:ident) => {
        crate::context::Callback::Password($flags.phase())
    };
    (@callback authenticate, $flags:ident) => {
        crate::context::Callback::Authenticate
    };
    (@callback $other:ident, $flags:ident) => {
        crate::context::Callback::Other
    };
    ($group:ident, $method:ident, $decode:expr) => {
        /// Dispatch one callback and return its Linux-PAM code.
        ///
        /// # Safety
        /// A non-null `handle` must be a live Linux-PAM transaction with no
        /// concurrent or recursive use for this call. Invoke the matching
        /// entry only, with argument storage independent of replaced PAM items.
        /// For positive `argc`, a non-null `argv` must cover `argc` aligned,
        /// initialized pointers in one readable allocation. Each non-null element must satisfy
        /// [`std::ffi::CStr::from_ptr`]. The caller retains ownership and must
        /// keep the vector and strings unchanged throughout the call.
        /// The application must uphold the [native caller requirements](crate#native-caller-requirements).
        pub unsafe fn $method<M: $group>(
            handle: *mut c_void,
            bits: c_int,
            argc: c_int,
            argv: *mut *const c_char,
        ) -> c_int {
            guarded(|| {
                // SAFETY: The caller keeps the handle exclusive and arguments
                // stable across replacement. The method determines the entry.
                // Both borrows end in this closure.
                let inputs = unsafe { crate::context::inputs(handle, bits, argc, argv) };
                let (mut ctx, args) = match inputs {
                    Ok(inputs) => inputs,
                    Err(status) => return status,
                };
                match $decode(bits) {
                    Ok(flags) => {
                        ctx.callback = bridge!(@callback $method, flags);
                        M::$method(&mut ctx, flags, args)
                    },
                    Err(status) => status,
                }
            })
        }
    };
}

bridge!(Authentication, authenticate, |n| Ok(AuthFlags::from(n)));
bridge!(Authentication, set_credentials, CredentialFlags::try_from);
bridge!(Account, check_account, |n| Ok(AccountFlags::from(n)));
bridge!(Session, open_session, |n| Ok(SessionFlags::from(n)));
bridge!(Session, close_session, |n| Ok(SessionFlags::from(n)));
bridge!(Password, change_token, PasswordFlags::try_from);

#[cfg(test)]
mod tests {
    use super::guarded;
    use crate::Status;
    use std::panic::panic_any;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn guarded_results() {
        assert_eq!(guarded(|| Status::IGNORE), 25);
        assert_eq!(guarded(|| Status::ABORT), 26);
        assert_eq!(guarded(|| Status::NEW_AUTHTOK_REQD), 12);
        assert_eq!(guarded(|| Status::INCOMPLETE), 31);
        assert_eq!(guarded(|| panic!("synthetic")), 4);
        assert_eq!(guarded(|| Status::SESSION_ERR), 14);
        assert_eq!(guarded(|| Status::SUCCESS), 0);

        for code in 1..=31 {
            let status = Status::try_from(code).unwrap();
            assert_eq!(guarded(|| status), code);
        }
    }

    struct PanicOnFirstDrop(Arc<AtomicUsize>);

    impl Drop for PanicOnFirstDrop {
        fn drop(&mut self) {
            if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                panic_any(Self(Arc::clone(&self.0)));
            }
        }
    }

    #[test]
    fn normal_cleanup_panic_drops_its_payload() {
        let drops = Arc::new(AtomicUsize::new(0));
        let code = guarded(|| {
            let _local = PanicOnFirstDrop(Arc::clone(&drops));
            Status::IGNORE
        });
        assert_eq!(code, 4);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn payload_drop_panic_leaves_second_payload_undropped() {
        let drops = Arc::new(AtomicUsize::new(0));
        let payload = PanicOnFirstDrop(Arc::clone(&drops));
        assert_eq!(guarded(|| panic_any(payload)), 4);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(guarded(|| Status::SUCCESS), 0);
    }
}
