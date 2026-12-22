// SPDX-License-Identifier: GPL-3.0-or-later

use super::{Callback, Context};
use crate::native::PAM_AUTHTOK;
use crate::{native, Error, Status};
use std::ffi::{c_int, c_void, CStr};
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr;

/// A view of the current PAM token for one reader invocation.
///
/// The view cannot be formatted, duplicated, sent or shared across threads.
///
/// ```compile_fail,E0277
/// fn debug(token: pamlume::AuthToken<'_>) {
///     let _ = format_args!("{token:?}");
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn display(token: pamlume::AuthToken<'_>) {
///     let _ = format_args!("{token}");
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn require<T: Clone>() {}
/// require::<pamlume::AuthToken<'_>>();
/// ```
///
/// ```compile_fail,E0277
/// fn require<T: Copy>() {}
/// require::<pamlume::AuthToken<'_>>();
/// ```
///
/// ```compile_fail,E0277
/// fn require<T: Send>() {}
/// require::<pamlume::AuthToken<'_>>();
/// ```
///
/// ```compile_fail,E0277
/// fn require<T: Sync>() {}
/// require::<pamlume::AuthToken<'_>>();
/// ```
pub struct AuthToken<'a> {
    bytes: &'a [u8],
    _local: PhantomData<*const ()>,
}

impl AuthToken<'_> {
    /// Borrows the bytes without the terminating NUL or any UTF-8 conversion.
    ///
    /// The slice can be empty. Never log it or retain pointers into it.
    /// You are responsible for protecting and disposing of any copies you make.
    pub fn expose_bytes(&self) -> &[u8] {
        self.bytes
    }
}

/// The outcome of one [`Context::acquire_token`] request.
pub enum TokenAcquisition<R> {
    /// The reader's result. Availability alone proves nothing about identity.
    Available(R),
    /// `PAM_SILENT` suppressed prompting and no token was cached.
    Silent,
}

/// A rejected token operation or a failure accessing `PAM_AUTHTOK`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TokenError {
    /// The current entry point is outside `pam_sm_authenticate`.
    WrongCallback,
    /// A native failure or missing required output.
    Access(Error),
}

impl Context<'_> {
    fn token_handle(&self) -> Result<*mut c_void, TokenError> {
        match self.callback {
            Callback::Authenticate => Ok(self.handle.as_ptr()),
            Callback::Other => Err(TokenError::WrongCallback),
        }
    }

    /// Inspects the current authentication token without prompting.
    ///
    /// A null cache entry yields `Ok(None)`. Otherwise `read` runs once,
    /// even for an empty token, and returns the value inside `Ok(Some(_))`.
    /// Pamlume never copies, retains or automatically clears the token.
    ///
    /// # Errors
    /// Returns [`TokenError::WrongCallback`] outside `pam_sm_authenticate`.
    /// [`TokenError::Access`] preserves [`Error::Pam`] or [`Error::UnknownStatus`].
    /// No error invokes `read`.
    ///
    /// # Panics
    /// A panic in `read` propagates to the handler.
    ///
    /// # Examples
    /// The view cannot escape or overlap another mutable use of the context:
    ///
    /// ```compile_fail
    /// fn escape(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = ctx.with_cached_token(|token| token);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0500,E0501
    /// fn overlap(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = ctx.with_cached_token(|_| ctx.clear_token());
    /// }
    /// ```
    pub fn with_cached_token<R>(
        &mut self,
        read: impl for<'a> FnOnce(AuthToken<'a>) -> R,
    ) -> Result<Option<R>, TokenError> {
        let handle = self.token_handle()?;
        let mut slot = MaybeUninit::new(ptr::null());
        // SAFETY: The authentication handle is exclusive and the output slot writable.
        let code = unsafe { native::pam_get_item(handle, PAM_AUTHTOK, slot.as_mut_ptr()) };
        // SAFETY: On success PAM supplies null or a C string stable throughout read.
        unsafe { read_token(code, &slot, read) }
    }

    /// Acquires the current authentication token and calls `read` once if available.
    ///
    /// Under `PAM_SILENT`, only [`Self::with_cached_token`] runs. Absence yields
    /// [`TokenAcquisition::Silent`]. Otherwise Pamlume calls `pam_get_authtok`
    /// once. Linux-PAM can reuse the cached token or prompt with echo off.
    /// `Some` supplies literal bytes; `None` selects the native prompt.
    /// `use_first_pass` requires a cached token. Pamlume never retries.
    ///
    /// # Errors
    /// Returns [`TokenError::WrongCallback`] outside `pam_sm_authenticate`.
    /// [`TokenError::Access`] preserves [`Error::Pam`] or [`Error::UnknownStatus`].
    /// Linux-PAM 1.7.3 can report both cancellation and `PAM_CONV_AGAIN` as
    /// `PAM_AUTHTOK_ERR`; this gives no indication that a request is pending.
    /// A null success from `pam_get_authtok` yields [`Error::InvalidOutput`]
    /// inside [`TokenError::Access`]. No error invokes `read`.
    ///
    /// # Panics
    /// A panic in `read` propagates to the handler.
    ///
    /// # Examples
    /// Borrowed bytes cannot leave the reader:
    ///
    /// ```compile_fail,E0515
    /// fn escape(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = ctx.acquire_token(None, |token| token.expose_bytes());
    /// }
    /// ```
    pub fn acquire_token<R>(
        &mut self,
        prompt: Option<&CStr>,
        read: impl for<'a> FnOnce(AuthToken<'a>) -> R,
    ) -> Result<TokenAcquisition<R>, TokenError> {
        let result = if self.silent {
            self.with_cached_token(read)?
        } else {
            let handle = self.token_handle()?;
            let mut slot = MaybeUninit::new(ptr::null());
            let prompt = prompt.map_or(ptr::null(), CStr::as_ptr);
            // SAFETY: Authentication is exclusive, the conversation is live, the
            // slot writable and the independent prompt borrow covers this call.
            let code =
                unsafe { native::pam_get_authtok(handle, PAM_AUTHTOK, slot.as_mut_ptr(), prompt) };
            // SAFETY: A successful non-null result is PAM's stable C string
            // until read returns. The mutable context borrow excludes replacement.
            unsafe { read_token(code, &slot, read) }?
        };
        acquisition(result, self.silent)
    }

    /// Asks PAM to copy `value` into the current authentication token.
    ///
    /// Empty is a present value. The caller owns and disposes of the input.
    /// Replacement can overwrite the previous token even if allocation fails.
    ///
    /// # Errors
    /// Returns [`TokenError::WrongCallback`] outside `pam_sm_authenticate`.
    /// [`TokenError::Access`] preserves [`Error::Pam`] or [`Error::UnknownStatus`].
    pub fn set_token(&mut self, value: &CStr) -> Result<(), TokenError> {
        self.replace_token(Some(value))
    }

    /// Asks PAM to clear the current token without prompting.
    ///
    /// This cannot erase caller storage or guarantee rollback on failure.
    ///
    /// # Errors
    /// Returns [`TokenError::WrongCallback`] outside `pam_sm_authenticate`.
    /// [`TokenError::Access`] preserves [`Error::Pam`] or [`Error::UnknownStatus`].
    pub fn clear_token(&mut self) -> Result<(), TokenError> {
        self.replace_token(None)
    }

    fn replace_token(&mut self, value: Option<&CStr>) -> Result<(), TokenError> {
        let handle = self.token_handle()?;
        write_token(value, |input| {
            // SAFETY: The exclusive authentication handle outlives this call.
            // Input is null or a live C string independent of the replaced item;
            // no token reader can overlap this mutable context borrow.
            unsafe { native::pam_set_item(handle, PAM_AUTHTOK, input) }
        })
    }
}

fn check(code: c_int) -> Result<(), TokenError> {
    match Status::try_from(code).map_err(TokenError::Access)? {
        Status::SUCCESS => Ok(()),
        status => Err(TokenError::Access(Error::Pam(status))),
    }
}

fn write_token(
    value: Option<&CStr>,
    set: impl FnOnce(*const c_void) -> c_int,
) -> Result<(), TokenError> {
    check(set(value.map_or(ptr::null(), |s| s.as_ptr().cast())))
}

/// # Safety
/// On success the slot must hold null or a pointer satisfying [`CStr::from_ptr`]
/// throughout `read`, including any unwinding. Failure requires no initialization.
unsafe fn read_token<T, R>(
    code: c_int,
    slot: &MaybeUninit<*const T>,
    read: impl for<'a> FnOnce(AuthToken<'a>) -> R,
) -> Result<Option<R>, TokenError> {
    check(code)?;
    // SAFETY: Only success reaches this initialized slot.
    let value = unsafe { slot.assume_init() };
    if value.is_null() {
        return Ok(None);
    }
    // SAFETY: The caller guarantees a stable terminated string. The higher-ranked
    // reader cannot return a borrow into it.
    let bytes = unsafe { CStr::from_ptr(value.cast()) }.to_bytes();
    Ok(Some(read(AuthToken {
        bytes,
        _local: PhantomData,
    })))
}

fn acquisition<R>(result: Option<R>, silent: bool) -> Result<TokenAcquisition<R>, TokenError> {
    match result {
        Some(value) => Ok(TokenAcquisition::Available(value)),
        None if silent => Ok(TokenAcquisition::Silent),
        None => Err(TokenError::Access(Error::InvalidOutput)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_char;

    #[test]
    fn no_free_of_pam_token() {
        use crate::native::probe;

        let value = c"\xffprobe";
        let ptr = probe::allocate(value);
        let slot = MaybeUninit::new(ptr.as_ptr().cast_const());
        // SAFETY: The synthetic owner lends its terminated allocation for one read.
        let read = unsafe {
            read_token(0, &slot, |token| {
                token.expose_bytes().as_ptr() == ptr.as_ptr().cast::<u8>()
                    && token.expose_bytes() == value.to_bytes()
            })
        };
        assert_eq!(read, Ok(Some(true)));
        assert_eq!(probe::counts(), (0, 0));
        // SAFETY: The allocation is still live and the original extent is initialized.
        let bytes = unsafe {
            std::slice::from_raw_parts(ptr.as_ptr().cast::<u8>(), value.to_bytes_with_nul().len())
        };
        assert!(bytes == value.to_bytes_with_nul());
        // SAFETY: Only the synthetic owner disposes of the still-live buffer.
        unsafe { native::release(ptr) };
        assert_eq!(probe::finish(), (1, 0));
    }

    #[test]
    fn missing_cache_suppression_and_invalid_success_are_distinct() {
        let slot = MaybeUninit::new(ptr::null::<c_void>());
        let mut called = false;
        // SAFETY: Success supplies an initialized null pointer.
        let cached = unsafe { read_token(0, &slot, |_| called = true) }.unwrap();
        assert!(cached.is_none() && !called);
        assert!(matches!(
            acquisition(cached, true),
            Ok(TokenAcquisition::Silent)
        ));
        assert_eq!(
            acquisition(cached, false).err(),
            Some(TokenError::Access(Error::InvalidOutput))
        );
    }

    #[test]
    fn reader_borrows_original_bytes_once_even_when_empty() {
        let generated = [u8::MAX, 1, 0];
        for source in [&generated[..], &generated[2..]] {
            let slot = MaybeUninit::new(source.as_ptr().cast::<c_char>());
            let mut calls = 0;
            let inspect = |token: AuthToken<'_>| {
                calls += 1;
                let bytes = token.expose_bytes();
                bytes.as_ptr() == source.as_ptr() && bytes == &source[..source.len() - 1]
            };
            // SAFETY: Each slice is immutable and terminated for the whole read.
            let cached = unsafe { read_token(0, &slot, inspect) }.unwrap();
            assert!(calls == 1 && cached == Some(true));
            for silent in [false, true] {
                assert!(matches!(
                    acquisition(cached, silent),
                    Ok(TokenAcquisition::Available(true))
                ));
            }
        }
    }

    #[test]
    fn failures_ignore_unspecified_outputs_and_preserve_codes() {
        let slot = MaybeUninit::<*const c_char>::uninit();
        for (code, error) in [
            (5, Error::Pam(Status::BUF_ERR)),
            (7, Error::Pam(Status::AUTH_ERR)),
            (19, Error::Pam(Status::CONV_ERR)),
            (20, Error::Pam(Status::AUTHTOK_ERR)),
            (29, Error::Pam(Status::BAD_ITEM)),
            (30, Error::Pam(Status::CONV_AGAIN)),
            (31, Error::Pam(Status::INCOMPLETE)),
            (-1, Error::UnknownStatus(-1)),
            (32, Error::UnknownStatus(32)),
        ] {
            let mut called = false;
            // SAFETY: No failure status requires initialized output.
            let result = unsafe { read_token(code, &slot, |_| called = true) };
            assert_eq!(result, Err(TokenError::Access(error)));
            assert!(!called);
        }
    }

    #[test]
    fn assignment_passes_input_and_only_clearing_passes_null() {
        let generated = [u8::MAX, 1, 0];
        let marker = CStr::from_bytes_with_nul(&generated).unwrap();
        for value in [None, Some(c""), Some(marker)] {
            for (code, expected) in [
                (0, Ok(())),
                (5, Err(TokenError::Access(Error::Pam(Status::BUF_ERR)))),
                (29, Err(TokenError::Access(Error::Pam(Status::BAD_ITEM)))),
                (-2, Err(TokenError::Access(Error::UnknownStatus(-2)))),
            ] {
                let mut calls = 0;
                let result = write_token(value, |arg| {
                    calls += 1;
                    match value {
                        Some(input) => assert!(arg == input.as_ptr().cast::<c_void>()),
                        None => assert!(arg.is_null()),
                    }
                    code
                });
                assert_eq!(calls, 1);
                assert_eq!(result, expected);
                if let Err(error) = result {
                    let diagnostic = format!("{error:?}");
                    assert!(matches!(
                        diagnostic.as_str(),
                        "Access(Pam(Status(5)))"
                            | "Access(Pam(Status(29)))"
                            | "Access(UnknownStatus(-2))"
                    ));
                }
            }
        }
    }

    #[test]
    fn reader_unwind_reaches_dispatch_and_allows_a_fresh_read() {
        let slot = MaybeUninit::new(c"".as_ptr());
        let code = crate::dispatch::guarded(|| {
            // SAFETY: The static empty string remains valid through unwinding.
            let _: Result<Option<()>, _> = unsafe { read_token(0, &slot, |_| panic!("reader")) };
            Status::PERM_DENIED
        });
        assert_eq!(code, Status::SYSTEM_ERR.code());
        // SAFETY: The same static string is still readable and unchanged.
        let fresh = unsafe { read_token(0, &slot, |token| token.expose_bytes().is_empty()) };
        assert_eq!(fresh, Ok(Some(true)));
    }
}
