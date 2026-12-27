// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{reply::OwnedReply, Context};
use crate::{native, Error, Status};
use std::ffi::{c_char, c_int, CStr};
use std::marker::PhantomData;
use std::ptr::{self, NonNull};

/// Requested input visibility. The application controls actual echo behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Echo {
    /// Request visible input.
    On,
    /// Request hidden input.
    Off,
}

/// The outcome of one [`Context::prompt`] or [`Context::converse`] call.
#[must_use = "decide how to handle a pending prompt"]
pub enum PromptOutcome<R> {
    /// The reader's result, even when the reply was empty.
    Reply(R),
    /// The callback was silent. No input was requested.
    Silent,
    /// The conversation returned `PAM_CONV_AGAIN`.
    Pending,
}

/// A thread-bound view of an unverified reply during one reader call.
pub struct Reply<'a> {
    bytes: &'a [u8],
    _local: PhantomData<*const ()>,
}

impl<'a> Reply<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            _local: PhantomData,
        }
    }

    /// Borrows the original bytes without the terminating NUL or UTF-8 conversion.
    ///
    /// The slice may be empty. Never log it or retain pointers into it.
    /// Protect and dispose of any copies you make, regardless of echo style.
    pub fn expose_bytes(&self) -> &[u8] {
        self.bytes
    }
}

impl Context<'_> {
    /// Requests input once with a literal, nonsensitive message.
    ///
    /// Under `PAM_SILENT`, skips both the conversation and the reader.
    /// Otherwise calls `pam_prompt` once. Only a successful, present reply
    /// invokes `read`. This never caches a reply as an authentication token.
    /// Both echo styles receive the same cleanup. Pamlume overwrites the
    /// bytes before the first NUL and frees the string when the reader ends.
    ///
    /// On [`PromptOutcome::Pending`], a resumable handler may return
    /// [`Status::INCOMPLETE`] before nonrepeatable work. To resume, the
    /// application repeats the operation on the same handle with the same
    /// flags. Submit the same message and echo style on re-entry. Pamlume
    /// does not retry automatically.
    ///
    /// # Errors
    /// A null success returns [`Error::InvalidOutput`]. [`Error::Pam`]
    /// preserves other failures, including cancellation and raw `PAM_INCOMPLETE`.
    /// Unrecognized codes return [`Error::UnknownStatus`].
    ///
    /// # Panics
    /// A reader panic propagates after cleanup during ordinary unwinding.
    /// Panic hooks can run first. Aborting skips cleanup.
    pub fn prompt<R>(
        &mut self,
        echo: Echo,
        message: &CStr,
        read: impl for<'a> FnOnce(Reply<'a>) -> R,
    ) -> Result<PromptOutcome<R>, Error> {
        // SAFETY: The handle is exclusive. The fixed format consumes one
        // stable C string. The writable slot receives the application's
        // uniquely owned string on success, independent of PAM items.
        unsafe {
            prompt_once(
                self.silent,
                echo,
                message,
                |style, text, slot| {
                    native::pam_prompt(
                        self.handle.as_ptr(),
                        style,
                        slot,
                        c"%s".as_ptr(),
                        text.as_ptr(),
                    )
                },
                read,
            )
        }
    }
}

/// # Safety
/// On success, any non-null output must transfer exclusive ownership of a
/// writable C string satisfying the requirements of OwnedReply::new.
unsafe fn prompt_once<R>(
    silent: bool,
    echo: Echo,
    message: &CStr,
    invoke: impl FnOnce(c_int, &CStr, &mut *mut c_char) -> c_int,
    read: impl for<'a> FnOnce(Reply<'a>) -> R,
) -> Result<PromptOutcome<R>, Error> {
    if silent {
        return Ok(PromptOutcome::Silent);
    }
    let style = match echo {
        Echo::On => native::PAM_PROMPT_ECHO_ON,
        Echo::Off => native::PAM_PROMPT_ECHO_OFF,
    };
    let mut slot = ptr::null_mut();
    match Status::try_from(invoke(style, message, &mut slot))? {
        Status::SUCCESS => {
            let base = NonNull::new(slot).ok_or(Error::InvalidOutput)?;
            // SAFETY: Success transfers the original allocation to this guard.
            let owned = unsafe { OwnedReply::new(base) };
            Ok(PromptOutcome::Reply(
                owned.read(|bytes| read(Reply::new(bytes))),
            ))
        }
        Status::CONV_AGAIN => Ok(PromptOutcome::Pending),
        status => Err(Error::Pam(status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::probe;
    use std::panic::catch_unwind;

    #[test]
    fn prompt_silent_skips_native() {
        for echo in [Echo::Off, Echo::On] {
            // SAFETY: The callback never supplies an output.
            let result = unsafe {
                prompt_once::<()>(
                    true,
                    echo,
                    c"",
                    |_, _, _| panic!("native call"),
                    |_| panic!("reader"),
                )
            };
            assert!(matches!(result, Ok(PromptOutcome::Silent)));
        }
    }

    #[test]
    fn prompt_pending_once() {
        let mut calls = 0;
        // SAFETY: Pending input transfers no storage.
        let result = unsafe {
            prompt_once::<()>(
                false,
                Echo::On,
                c"",
                |_, _, _| {
                    calls += 1;
                    30
                },
                |_| panic!("reader"),
            )
        };
        assert_eq!(calls, 1);
        assert!(matches!(result, Ok(PromptOutcome::Pending)));
    }

    #[test]
    fn prompt_literal_bytes() {
        for (echo, expected) in [(Echo::Off, 1), (Echo::On, 2)] {
            let mut reads = 0;
            // SAFETY: The only success transfers a fresh C string to the guard.
            let result = unsafe {
                prompt_once(
                    false,
                    echo,
                    c"\xfe%s %%",
                    |style, message, slot| {
                        assert_eq!(style, expected);
                        assert_eq!(message.to_bytes(), b"\xfe%s %%");
                        *slot = probe::allocate(c"\xffprobe").as_ptr();
                        0
                    },
                    |reply| {
                        reads += 1;
                        assert_eq!(probe::counts(), (0, 0));
                        reply.expose_bytes() == b"\xffprobe"
                    },
                )
            };
            assert!(matches!(result, Ok(PromptOutcome::Reply(true))));
            assert_eq!(reads, 1);
            assert_eq!(probe::finish(), (1, 1));
        }
    }

    #[test]
    fn prompt_empty_vs_null() {
        // SAFETY: Fresh, uniquely owned empty C string.
        let empty = unsafe {
            prompt_once(
                false,
                Echo::Off,
                c"",
                |_, _, slot| {
                    *slot = probe::allocate(c"").as_ptr();
                    0
                },
                |reply| reply.expose_bytes().is_empty(),
            )
        };
        assert!(matches!(empty, Ok(PromptOutcome::Reply(true))));
        assert_eq!(probe::finish(), (1, 1));
        // SAFETY: The output slot remains null.
        let missing =
            unsafe { prompt_once::<()>(false, Echo::On, c"", |_, _, _| 0, |_| panic!("reader")) };
        assert!(matches!(missing, Err(Error::InvalidOutput)));
    }

    #[test]
    fn prompt_failure_skips_reader() {
        for (code, expected) in [
            (19, Error::Pam(Status::CONV_ERR)),
            (26, Error::Pam(Status::ABORT)),
            (31, Error::Pam(Status::INCOMPLETE)),
            (-7, Error::UnknownStatus(-7)),
            (52, Error::UnknownStatus(52)),
        ] {
            // SAFETY: No storage is transferred on failure.
            let result = unsafe {
                prompt_once::<()>(false, Echo::Off, c"", |_, _, _| code, |_| panic!("reader"))
            };
            assert!(matches!(result, Err(error) if error == expected));
        }
    }

    #[test]
    fn reader_unwind_cleanup() {
        for echo in [Echo::Off, Echo::On] {
            let result = catch_unwind(|| {
                // SAFETY: The only success transfers a fresh C string to the guard.
                let _ = unsafe {
                    prompt_once::<()>(
                        false,
                        echo,
                        c"",
                        |_, _, slot| {
                            *slot = probe::allocate(c"\xffprobe").as_ptr();
                            0
                        },
                        |reply| {
                            assert!(reply.expose_bytes() == b"\xffprobe");
                            panic!("reader")
                        },
                    )
                };
            });
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"reader"));
            assert_eq!(probe::finish(), (1, 1));
        }
    }
}
