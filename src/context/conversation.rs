// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{reply::OwnedReply, Context, PromptOutcome, Reply};
use crate::native::{self, MessageStyle, Response, PAM_MAX_MSG_SIZE, PAM_MAX_NUM_MSG};
use crate::{Error, Status};
use std::ffi::{c_int, CStr};
use std::ptr::{self, NonNull};

/// A literal, nonsensitive message for one Linux-PAM conversation.
#[derive(Clone, Copy)]
pub enum Message<'a> {
    /// Display information.
    Info(&'a CStr),
    /// Display an error or warning.
    Error(&'a CStr),
    /// Request visible input.
    EchoOn(&'a CStr),
    /// Request hidden input.
    EchoOff(&'a CStr),
}

impl<'a> Message<'a> {
    fn parts(self) -> (c_int, &'a CStr) {
        match self {
            Self::Info(text) => (MessageStyle::Info as c_int, text),
            Self::Error(text) => (MessageStyle::Error as c_int, text),
            Self::EchoOn(text) => (native::PAM_PROMPT_ECHO_ON, text),
            Self::EchoOff(text) => (native::PAM_PROMPT_ECHO_OFF, text),
        }
    }
}

/// Failure to submit a batch or receive a complete response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationError {
    /// Outside 1–32 messages or over 512 bytes including NUL in any message.
    InvalidCount,
    /// Missing array, nonzero response code, missing input or unexpected display reply.
    InvalidResponse,
    /// Failed to obtain or invoke the application's conversation.
    Access(Error),
}

/// Thread-bound view of the complete, unverified response during a reader call.
pub struct Replies<'a> {
    batch: &'a Batch,
}

impl Replies<'_> {
    /// Borrows the input at the original zero-based message index.
    ///
    /// Display slots and out-of-range indices yield `None`. An empty input
    /// has a present [`Reply`]. Protect and dispose of any copies.
    pub fn get(&self, index: usize) -> Option<Reply<'_>> {
        let base = NonNull::new(self.batch.slots().get(index)?.response)?;
        // SAFETY: Only validated slots are exposed. The array guard keeps
        // every transferred string immutable and live through this borrow.
        let text = unsafe { CStr::from_ptr(base.as_ptr()) };
        Some(Reply::new(text.to_bytes()))
    }
}

impl Context<'_> {
    /// Submits 1–32 text messages in one Linux-PAM application callback.
    ///
    /// Each message may contain up to 512 bytes including NUL. A valid
    /// silent request skips lookup, callback and reader. Success invokes
    /// `read` once after checking the complete response. No token is set.
    /// The application controls actual echo behavior.
    ///
    /// On [`PromptOutcome::Pending`], a resumable handler may return
    /// [`Status::INCOMPLETE`] before nonrepeatable work. Repeat the full
    /// batch in the same order on re-entry with the same handle and flags.
    /// Pamlume never retries automatically.
    ///
    /// # Errors
    /// [`ConversationError`] distinguishes request bounds, malformed replies
    /// and access failures. Only `PAM_CONV_AGAIN` from the callback is pending.
    ///
    /// # Panics
    /// On return or ordinary reader unwind, Pamlume overwrites the bytes
    /// before each first NUL and releases all strings and the array. Panic
    /// hooks can run first. Aborts skip cleanup.
    pub fn converse<R>(
        &mut self,
        messages: &[Message<'_>],
        read: impl for<'a> FnOnce(Replies<'a>) -> R,
    ) -> Result<PromptOutcome<R>, ConversationError> {
        // SAFETY: The handle is exclusive. A successful lookup borrows a
        // live pam_conv. Its callback accepts a writable vector of pointers
        // to stable messages, retains nothing, and transfers the allocations
        // described by batch_once only on success.
        unsafe {
            batch_once(
                self.silent,
                messages,
                |vector, out| {
                    let mut item = ptr::null();
                    let code =
                        native::pam_get_item(self.handle.as_ptr(), native::PAM_CONV, &mut item);
                    let status = Status::try_from(code)?;
                    if status != Status::SUCCESS {
                        return Err(Error::Pam(status));
                    }
                    let conv = item
                        .cast::<native::Conv>()
                        .as_ref()
                        .ok_or(Error::InvalidOutput)?;
                    let callback = conv.callback.ok_or(Error::InvalidOutput)?;
                    Ok(callback(
                        vector.len() as c_int,
                        vector.as_mut_ptr(),
                        out,
                        conv.data,
                    ))
                },
                read,
            )
        }
    }
}

// Owns every string from the moment a successful array is adopted.
// Even invalid response metadata must not prevent disposal of later slots.
struct Batch {
    base: NonNull<Response>,
    len: usize,
}

impl Batch {
    fn slots(&self) -> &[Response] {
        // SAFETY: One aligned allocation contains len initialized entries.
        // The count is bounded by PAM_MAX_NUM_MSG and no mutation occurs
        // while any reader borrows the batch.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr(), self.len) }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        for slot in self.slots() {
            if let Some(base) = NonNull::new(slot.response) {
                // SAFETY: Every non-null string is a separate transferred
                // allocation, regardless of style or response code.
                drop(unsafe { OwnedReply::new(base) });
            }
        }
        let bytes = self.base.as_ptr().cast::<u8>();
        for i in 0..self.len * size_of::<Response>() {
            // SAFETY: All borrows have ended. Write the entire owned array,
            // including padding, without reading uninitialized bytes.
            unsafe { bytes.add(i).write_volatile(0) };
        }
        // SAFETY: Only the guard owns this original C allocation.
        unsafe { native::release(self.base) };
    }
}

/// # Safety
/// On success a non-null output must transfer an exclusive writable array
/// of messages.len() initialized, aligned Responses, freeable with C free.
/// Each non-null string must independently meet OwnedReply::new's contract,
/// even on malformed responses. All allocations must be disjoint.
unsafe fn batch_once<R>(
    silent: bool,
    messages: &[Message<'_>],
    invoke: impl FnOnce(&mut [*const native::Message], &mut *mut Response) -> Result<c_int, Error>,
    read: impl for<'a> FnOnce(Replies<'a>) -> R,
) -> Result<PromptOutcome<R>, ConversationError> {
    use ConversationError::{Access, InvalidCount, InvalidResponse};

    let len = messages.len();
    if !(1..=PAM_MAX_NUM_MSG).contains(&len) {
        return Err(InvalidCount);
    }
    let mut entries = [const {
        native::Message {
            style: 0,
            message: ptr::null(),
        }
    }; PAM_MAX_NUM_MSG];
    for (entry, message) in entries.iter_mut().zip(messages) {
        let (style, text) = message.parts();
        if text.to_bytes_with_nul().len() > PAM_MAX_MSG_SIZE {
            return Err(InvalidCount);
        }
        *entry = native::Message {
            style,
            message: text.as_ptr(),
        };
    }
    if silent {
        return Ok(PromptOutcome::Silent);
    }
    let mut pointers = entries.each_ref().map(ptr::from_ref);
    let mut out = ptr::null_mut();
    let code = invoke(&mut pointers[..len], &mut out).map_err(Access)?;
    match Status::try_from(code).map_err(Access)? {
        Status::SUCCESS => (),
        Status::CONV_AGAIN => return Ok(PromptOutcome::Pending),
        status => return Err(Access(Error::Pam(status))),
    }
    let batch = Batch {
        base: NonNull::new(out).ok_or(InvalidResponse)?,
        len,
    };
    let slots = batch.slots();
    for (slot, message) in slots.iter().zip(messages) {
        let expects_input = matches!(message, Message::EchoOn(_) | Message::EchoOff(_));
        let has_reply = !slot.response.is_null();
        if slot.code != 0 || expects_input != has_reply {
            return Err(InvalidResponse);
        }
    }
    Ok(PromptOutcome::Reply(read(Replies { batch: &batch })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::probe;
    use std::panic::catch_unwind;

    const MIXED: [Message<'_>; 4] = [
        Message::Info(c"%s"),
        Message::EchoOn(c""),
        Message::Error(c"%%"),
        Message::EchoOff(c"\xfe"),
    ];
    const GOOD: [(Option<&CStr>, c_int); 4] = [
        (None, 0),
        (Some(c""), 0),
        (None, 0),
        (Some(c"\xffprobe"), 0),
    ];

    fn mixed<R>(
        slots: [(Option<&CStr>, c_int); 4],
        read: impl for<'a> FnOnce(Replies<'a>) -> R,
    ) -> Result<PromptOutcome<R>, ConversationError> {
        // SAFETY: The callback transfers a fresh array and independent C strings.
        unsafe {
            batch_once(
                false,
                &MIXED,
                |vector, out| {
                    assert_eq!(vector.len(), 4);
                    for (&p, (style, text)) in
                        vector
                            .iter()
                            .zip([(4, c"%s"), (2, c""), (3, c"%%"), (1, c"\xfe")])
                    {
                        assert!(!p.is_null());
                        assert_eq!((*p).style, style);
                        assert!(CStr::from_ptr((*p).message) == text);
                    }
                    *out = probe::responses(&slots);
                    Ok(0)
                },
                read,
            )
        }
    }

    #[test]
    fn batch_mixed_order() {
        let result = mixed(GOOD, |replies| {
            assert_eq!(probe::counts(), (0, 0));
            assert!(replies.get(0).is_none() && replies.get(2).is_none());
            assert!(replies.get(4).is_none() && replies.get(usize::MAX).is_none());
            assert!(replies.get(3).unwrap().expose_bytes() == b"\xffprobe");
            replies.get(1).unwrap().expose_bytes().is_empty()
        });
        assert!(matches!(result, Ok(PromptOutcome::Reply(true))));
        assert_eq!(probe::finish(), (3, 3));
    }

    #[test]
    fn batch_boundary_count() {
        let mut bytes = [1; 513];
        bytes[512] = 0;
        let long = CStr::from_bytes_with_nul(&bytes).unwrap();
        let messages = [Message::Info(&long[1..]); 33];
        for silent in [false, true] {
            for bad in [
                &messages[..0],
                &messages[..],
                &[Message::Info(c""), Message::Error(long)],
            ] {
                // SAFETY: Neither callback supplies storage.
                let result = unsafe {
                    batch_once::<()>(
                        silent,
                        bad,
                        |_, _| panic!("native call"),
                        |_| panic!("reader"),
                    )
                };
                assert!(matches!(result, Err(ConversationError::InvalidCount)));
            }
            for n in [1, 32] {
                // SAFETY: Transfer exactly n initialized display slots on success.
                let result = unsafe {
                    batch_once(
                        silent,
                        &messages[..n],
                        |vector, out| {
                            assert!(!silent);
                            assert_eq!(vector.len(), n);
                            *out = probe::responses(&[(None, 0); 32][..n]);
                            Ok(0)
                        },
                        |r| r.get(n - 1).is_none(),
                    )
                };
                if silent {
                    assert!(matches!(result, Ok(PromptOutcome::Silent)));
                } else {
                    assert!(matches!(result, Ok(PromptOutcome::Reply(true))));
                    assert_eq!(probe::finish(), (1, 1));
                }
            }
        }
    }

    #[test]
    fn batch_full_cleanup() {
        // SAFETY: Transfer a full array with one separate C allocation per slot.
        let result = unsafe {
            batch_once(
                false,
                &[Message::EchoOff(c""); 32],
                |_, out| {
                    *out = probe::responses(&[(Some(c"probe"), 0); 32]);
                    Ok(0)
                },
                |replies| replies.get(31).unwrap().expose_bytes() == b"probe",
            )
        };
        assert!(matches!(result, Ok(PromptOutcome::Reply(true))));
        assert_eq!(probe::finish(), (33, 33));
    }

    #[test]
    fn batch_pending_no_partial_read() {
        for (code, expected) in [
            (30, None),
            (19, Some(Error::Pam(Status::CONV_ERR))),
            (26, Some(Error::Pam(Status::ABORT))),
            (31, Some(Error::Pam(Status::INCOMPLETE))),
            (99, Some(Error::UnknownStatus(99))),
        ] {
            let mut calls = 0;
            // SAFETY: No output on pending, cancellation or failure.
            let result = unsafe {
                batch_once::<()>(
                    false,
                    &MIXED,
                    |_, _| {
                        calls += 1;
                        Ok(code)
                    },
                    |_| panic!("reader"),
                )
            };
            assert_eq!(calls, 1);
            match expected {
                Some(error) => {
                    assert!(matches!(result, Err(ConversationError::Access(e)) if e == error))
                }
                None => assert!(matches!(result, Ok(PromptOutcome::Pending))),
            }
        }
    }

    #[test]
    fn batch_invalid_response_code() {
        for i in 0..4 {
            let mut bad = GOOD;
            bad[i].1 = -1;
            let result = mixed::<()>(bad, |_| panic!("reader"));
            assert!(matches!(result, Err(ConversationError::InvalidResponse)));
            assert_eq!(probe::finish(), (3, 3));
        }
    }

    #[test]
    fn batch_missing_or_unexpected() {
        // SAFETY: Null success transfers no storage.
        let result = unsafe { batch_once::<()>(false, &MIXED, |_, _| Ok(0), |_| panic!("reader")) };
        assert!(matches!(result, Err(ConversationError::InvalidResponse)));
        for i in 0..4 {
            let mut bad = GOOD;
            let count = if bad[i].0.take().is_some() {
                2
            } else {
                bad[i].0 = Some(c"unexpected");
                4
            };
            let result = mixed::<()>(bad, |_| panic!("reader"));
            assert!(matches!(result, Err(ConversationError::InvalidResponse)));
            assert_eq!(probe::finish(), (count, count));
        }
    }

    #[test]
    fn batch_unwind_cleanup() {
        let result = catch_unwind(|| {
            let _ = mixed::<()>(GOOD, |replies| {
                assert!(replies.get(3).unwrap().expose_bytes() == b"\xffprobe");
                panic!("reader")
            });
        });
        assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"reader"));
        assert_eq!(probe::finish(), (3, 3));
    }
}
