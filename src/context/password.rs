// SPDX-License-Identifier: MIT OR Apache-2.0

use super::token::{Item, Tokens};
use super::{AuthToken, Callback, Context, TokenAcquisition, TokenError};
use crate::{Error, PasswordPhase};
use std::ffi::CStr;

/// The previous password (`PAM_OLDAUTHTOK`), borrowed for one reader.
pub struct OldPassword<'a>(AuthToken<'a>);

impl OldPassword<'_> {
    /// Borrows the original bytes without the NUL. Protect any copies.
    pub fn expose_bytes(&self) -> &[u8] {
        self.0.expose_bytes()
    }
}

/// A proposed replacement (`PAM_AUTHTOK`), possibly cached and unconfirmed.
pub struct NewPassword<'a>(AuthToken<'a>);

impl NewPassword<'_> {
    /// Borrows the original bytes without the NUL. Protect any copies.
    pub fn expose_bytes(&self) -> &[u8] {
        self.0.expose_bytes()
    }
}

/// A rejected password operation or a failure to access a PAM item.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PasswordError {
    /// The active password phase forbids the operation. No native call occurs.
    WrongPhase,
    /// A native failure, unknown status or missing required output.
    Access(Error),
}

/// Exclusive password access during one `pam_sm_chauthtok` phase.
///
/// A present value (including an empty one) invokes the reader once. No
/// error or missing value invokes it. The bytes belong to PAM and may be
/// non-UTF-8. Keep them out of diagnostics, panic payloads and retained state.
///
/// Each acquisition under `PAM_SILENT` only checks the cache and returns
/// [`TokenAcquisition::Silent`] on a miss. Otherwise it calls `pam_get_authtok`
/// once. `Some` supplies literal prompt bytes and `None` selects the native
/// prompt. A null success from the helper yields [`Error::InvalidOutput`].
/// Library errors preserve the status received, even when Linux-PAM maps
/// cancellation or `PAM_CONV_AGAIN` to `PAM_AUTHTOK_ERR`. Never infer a
/// pending request from that error. Pamlume does not retry or update accounts.
pub struct PasswordAccess<'a> {
    phase: PasswordPhase,
    tokens: Tokens<'a>,
}

impl Context<'_> {
    /// Borrows password access for the phase validated by dispatch.
    ///
    /// # Errors
    /// Returns [`TokenError::WrongCallback`] outside `pam_sm_chauthtok`.
    pub fn password(&mut self) -> Result<PasswordAccess<'_>, TokenError> {
        let Callback::Password(phase) = self.callback else {
            return Err(TokenError::WrongCallback);
        };
        Ok(PasswordAccess {
            phase,
            tokens: Tokens::new(self),
        })
    }
}

impl PasswordAccess<'_> {
    fn require(&self, phase: PasswordPhase) -> Result<(), PasswordError> {
        if self.phase == phase {
            Ok(())
        } else {
            Err(PasswordError::WrongPhase)
        }
    }

    /// Reads the previous password in either phase without prompting.
    /// Returns `Ok(None)` on a cache miss.
    ///
    /// # Errors
    /// [`PasswordError::Access`] preserves a failed lookup.
    ///
    /// # Panics
    /// A reader panic propagates to the handler.
    pub fn with_cached_old<R>(
        &mut self,
        read: impl for<'a> FnOnce(OldPassword<'a>) -> R,
    ) -> Result<Option<R>, PasswordError> {
        self.tokens
            .cached(Item::Old, |v| read(OldPassword(v)))
            .map_err(PasswordError::Access)
    }

    /// Acquires the previous password during the preliminary check.
    /// A cache miss can prompt once. Availability does not verify identity.
    ///
    /// # Errors
    /// Returns [`PasswordError::WrongPhase`] during update or
    /// [`PasswordError::Access`] for a failed acquisition.
    ///
    /// # Panics
    /// A reader panic propagates to the handler.
    pub fn acquire_old<R>(
        &mut self,
        prompt: Option<&CStr>,
        read: impl for<'a> FnOnce(OldPassword<'a>) -> R,
    ) -> Result<TokenAcquisition<R>, PasswordError> {
        self.require(PasswordPhase::Preliminary)?;
        self.tokens
            .acquire(Item::Old, prompt, |v| read(OldPassword(v)))
            .map_err(PasswordError::Access)
    }

    /// Reads the proposed replacement during update without prompting.
    /// Returns `Ok(None)` on a cache miss.
    ///
    /// # Errors
    /// Returns [`PasswordError::WrongPhase`] during preliminary checks or
    /// [`PasswordError::Access`] for a failed lookup.
    ///
    /// # Panics
    /// A reader panic propagates to the handler.
    pub fn with_cached_new<R>(
        &mut self,
        read: impl for<'a> FnOnce(NewPassword<'a>) -> R,
    ) -> Result<Option<R>, PasswordError> {
        self.require(PasswordPhase::Update)?;
        self.tokens
            .cached(Item::Current, |v| read(NewPassword(v)))
            .map_err(PasswordError::Access)
    }

    /// Acquires the proposed replacement during update. Linux-PAM can
    /// prompt twice or reuse a cached value with no confirmation. Availability
    /// guarantees neither verification nor an updated account.
    ///
    /// # Errors
    /// Returns [`PasswordError::WrongPhase`] during preliminary checks or
    /// [`PasswordError::Access`] for acquisition failures, including
    /// `PAM_TRY_AGAIN` on a mismatch in Linux-PAM 1.7.3.
    ///
    /// # Panics
    /// A reader panic propagates to the handler.
    pub fn acquire_new<R>(
        &mut self,
        prompt: Option<&CStr>,
        read: impl for<'a> FnOnce(NewPassword<'a>) -> R,
    ) -> Result<TokenAcquisition<R>, PasswordError> {
        self.require(PasswordPhase::Update)?;
        self.tokens
            .acquire(Item::Current, prompt, |v| read(NewPassword(v)))
            .map_err(PasswordError::Access)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use crate::*;
    use std::cell::{Cell, RefCell};
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr;

    thread_local! {
        static CALLS: RefCell<Vec<(bool, i32)>> = const { RefCell::new(Vec::new()) };
        static FAILURE: Cell<Option<i32>> = const { Cell::new(None) };
        static READS: Cell<usize> = const { Cell::new(0) };
    }

    // The unit-test token backend accepts an opaque sentinel and lends static strings.
    /// # Safety
    /// The caller must supply a writable pointer slot.
    pub(crate) unsafe fn pam_get_item(_: *const c_void, item: i32, out: *mut *const c_void) -> i32 {
        CALLS.with_borrow_mut(|calls| calls.push((false, item)));
        // SAFETY: The token adapter provides a writable slot.
        unsafe { *out = c"".as_ptr().cast() };
        0
    }

    /// # Safety
    /// The caller must supply a writable pointer slot.
    pub(crate) unsafe fn pam_get_authtok(
        _: *mut c_void,
        item: i32,
        out: *mut *const c_char,
        _: *const c_char,
    ) -> i32 {
        CALLS.with_borrow_mut(|calls| calls.push((true, item)));
        if let Some(code) = FAILURE.get() {
            // Leave the caller's initialized null slot untouched.
            return code;
        }
        // SAFETY: The token adapter provides a writable slot.
        unsafe { *out = c"\xff".as_ptr() };
        0
    }

    /// # Safety
    /// Accepts any pointers and never dereferences them.
    pub(crate) unsafe fn pam_set_item(_: *mut c_void, _: i32, _: *const c_void) -> i32 {
        panic!("unexpected token mutation")
    }

    struct Matrix;
    fn outside(ctx: &mut Context<'_>) -> Status {
        assert!(matches!(ctx.password(), Err(TokenError::WrongCallback)));
        Status::IGNORE
    }
    impl Authentication for Matrix {
        fn authenticate(ctx: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
            outside(ctx)
        }
        fn set_credentials(ctx: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> Status {
            outside(ctx)
        }
    }
    impl Account for Matrix {
        fn check_account(ctx: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
            outside(ctx)
        }
    }
    impl Session for Matrix {
        fn open_session(ctx: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
            outside(ctx)
        }
        fn close_session(ctx: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
            outside(ctx)
        }
    }
    fn inspect(bytes: &[u8]) -> bool {
        READS.set(READS.get() + 1);
        bytes.is_empty()
    }
    impl Password for Matrix {
        fn change_token(ctx: &mut Context<'_>, f: PasswordFlags, _: Arguments<'_>) -> Status {
            assert_eq!(
                ctx.with_cached_token(|v| inspect(v.expose_bytes())),
                Err(TokenError::WrongCallback)
            );
            assert_eq!(
                ctx.acquire_token(None, |v| inspect(v.expose_bytes())).err(),
                Some(TokenError::WrongCallback)
            );
            assert_eq!(ctx.clear_token(), Err(TokenError::WrongCallback));
            assert_eq!(ctx.set_token(c""), Err(TokenError::WrongCallback));
            let mut access = ctx.password().unwrap();
            let update = f.phase() == PasswordPhase::Update;
            let wrong = PasswordError::WrongPhase;
            assert_eq!(
                access.with_cached_old(|v| inspect(v.expose_bytes())),
                Ok(Some(true))
            );
            let old = access.acquire_old(None, |v| inspect(v.expose_bytes()));
            let cached = access.with_cached_new(|v| inspect(v.expose_bytes()));
            let new = access.acquire_new(None, |v| inspect(v.expose_bytes()));
            let acquired = if update {
                assert_eq!(old.err(), Some(wrong));
                assert_eq!(cached, Ok(Some(true)));
                new
            } else {
                assert_eq!(cached, Err(wrong));
                assert_eq!(new.err(), Some(wrong));
                old
            };
            assert!(
                matches!(acquired, Ok(TokenAcquisition::Available(empty)) if empty == f.silent())
            );
            if f.expired_only() {
                Status::IGNORE
            } else {
                Status::PERM_DENIED
            }
        }
    }

    #[test]
    fn token_failures_preserve_status_without_a_reader() {
        let mut sentinel = 0_u8;
        // SAFETY: This exclusive sentinel is only used by the synthetic token backend.
        let (mut ctx, _) = unsafe {
            crate::context::inputs(ptr::from_mut(&mut sentinel).cast(), 0, 0, ptr::null_mut())
        }
        .unwrap();
        for (code, error) in [
            (0, Error::InvalidOutput),
            (20, Error::Pam(Status::AUTHTOK_ERR)),
            (24, Error::Pam(Status::TRY_AGAIN)),
            (30, Error::Pam(Status::CONV_AGAIN)),
            (31, Error::Pam(Status::INCOMPLETE)),
            (-1, Error::UnknownStatus(-1)),
        ] {
            FAILURE.set(Some(code));
            ctx.callback = super::Callback::Authenticate;
            let auth = ctx.acquire_token(None, |v| inspect(v.expose_bytes()));
            assert_eq!(auth.err(), Some(TokenError::Access(error)));
            ctx.callback = super::Callback::Password(PasswordPhase::Preliminary);
            let old = ctx
                .password()
                .unwrap()
                .acquire_old(None, |v| inspect(v.expose_bytes()));
            assert_eq!(old.err(), Some(PasswordError::Access(error)));
            ctx.callback = super::Callback::Password(PasswordPhase::Update);
            let new = ctx
                .password()
                .unwrap()
                .acquire_new(None, |v| inspect(v.expose_bytes()));
            assert_eq!(new.err(), Some(PasswordError::Access(error)));
            assert_eq!(READS.take(), 0);
            assert_eq!(CALLS.take(), [(true, 6), (true, 7), (true, 6)]);
        }
        FAILURE.set(None);
    }

    #[test]
    fn password_phase_matrix() {
        use crate::dispatch::*;
        type Bridge = unsafe fn(*mut c_void, c_int, c_int, *mut *const c_char) -> c_int;
        let call = |entry: Bridge, flags| {
            let mut sentinel = 0_u8;
            // SAFETY: The synthetic transaction is exclusive. These handlers access only
            // the test token backend above, never libpam. The argument vector is empty.
            unsafe {
                entry(
                    ptr::from_mut(&mut sentinel).cast(),
                    flags,
                    0,
                    ptr::null_mut(),
                )
            }
        };
        for phase in [0, 0x4000, 0x2000, 0x6000] {
            for extra in [0, 0x20, i32::MIN, 0x8020, 0x108000] {
                let flags = phase | extra;
                for entry in [
                    authenticate::<Matrix> as Bridge,
                    set_credentials::<Matrix>,
                    check_account::<Matrix>,
                    open_session::<Matrix>,
                    close_session::<Matrix>,
                ] {
                    assert_eq!(call(entry, flags | 2), Status::IGNORE.code());
                    assert!(CALLS.take().is_empty());
                    assert_eq!(READS.take(), 0);
                }
                let result = call(change_token::<Matrix>, flags);
                let helper = extra & 0x8000 == 0;
                let expected = match phase {
                    0x4000 => vec![(false, 7), (helper, 7)],
                    0x2000 => vec![(false, 7), (false, 6), (helper, 6)],
                    _ => vec![],
                };
                let status = if expected.is_empty() {
                    Status::SERVICE_ERR
                } else if extra & 0x20 != 0 {
                    Status::IGNORE
                } else {
                    Status::PERM_DENIED
                };
                assert_eq!(result, status.code());
                assert_eq!(READS.take(), expected.len());
                assert_eq!(CALLS.take(), expected);
            }
        }
    }
}
