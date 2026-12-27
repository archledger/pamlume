// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    conversation::{callback, Answers, State},
    Account, Authentication, Cause, Cleanup, ClientError, Conversation, Failure, Outcome, Step,
};
use crate::{
    dispatch::guarded,
    native::{client::*, Conv},
    Status,
};
use std::cell::Cell;
use std::ffi::{c_void, CStr};
use std::ptr::{self, NonNull};

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
}

// Held through end, handler disposal and any panic payload destructors.
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        let _ = ACTIVE.try_with(|active| active.set(false));
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Ready,
    Waiting,
    Authenticated,
    ChangeRequired,
    Recheck,
    Approved,
    Established,
    Open,
    Closed,
    Stopped,
}

/// One thread-bound attempt with exclusive access to an opaque PAM handle.
///
/// Dropping attempts quiet teardown. Only [`Self::finish`] or [`Self::cancel`]
/// can report it. Forgetting the transaction may leak all resources.
///
/// ```compile_fail,E0277
/// use pamlume::client::{Conversation, Message, Reply, Transaction};
/// struct Script;
/// impl Conversation for Script {
///     fn respond(&mut self, _: &[Message<'_>]) -> Reply { Reply::Cancel }
/// }
/// fn require_send<T: Send>() {}
/// require_send::<Transaction<Script>>();
/// ```
///
/// ```compile_fail,E0277
/// use pamlume::client::{Conversation, Message, Reply, Transaction};
/// struct Script;
/// impl Conversation for Script {
///     fn respond(&mut self, _: &[Message<'_>]) -> Reply { Reply::Cancel }
/// }
/// fn require_sync<T: Sync>() {}
/// require_sync::<Transaction<Script>>();
/// ```
///
/// ```compile_fail,E0382
/// use pamlume::client::{Conversation, Message, Reply, Transaction};
/// struct Script;
/// impl Conversation for Script {
///     fn respond(&mut self, _: &[Message<'_>]) -> Reply { Reply::Cancel }
/// }
/// fn twice(tx: Transaction<Script>) {
///     let _ = tx.finish();
///     let _ = tx.finish();
/// }
/// ```
pub struct Transaction<C: Conversation + 'static> {
    handle: Option<NonNull<c_void>>,
    state: Option<NonNull<State<C>>>,
    phase: Phase,
    last: i32,
    primary: Option<Failure>,
    cleanup: Cleanup,
    _permit: Permit,
}

const DISPOSAL_FAILURE: Failure = Failure {
    step: Step::Dispose,
    cause: Cause::Disposal,
    native: None,
};

fn dispose(value: impl Sized) -> Outcome {
    if std::thread::panicking() {
        std::mem::forget(value);
        return Outcome::Retained;
    }
    if guarded(|| {
        drop(value);
        Status::SUCCESS
    }) == Status::SUCCESS.code()
    {
        Outcome::Success
    } else {
        Outcome::Failed(DISPOSAL_FAILURE)
    }
}

impl<C: Conversation + 'static> Transaction<C> {
    /// Start a single synthetic attempt, passing the optional user bytes unchanged.
    ///
    /// # Safety
    /// Only use a fresh single-threaded worker in a disposable offline guest.
    /// Verify Linux-PAM 1.7.3, the private read-only `pamlume-probe` policy,
    /// synthetic identity, modules and runtime files before entry. Exclude
    /// fallback policy, real effects, fork, concurrent or nested PAM use,
    /// service or conversation replacement, reloads and foreign unwinding.
    /// Require repeatable authentication requests without repeated effects
    /// and safe deletion after open or close returns `PAM_SESSION_ERR`.
    ///
    /// Native code must preserve the descriptor's data pointer and provenance,
    /// invoke only synchronous callbacks on this thread during these calls,
    /// and have no other users of that pointer (including failure delays).
    /// Supply an aligned initialized vector of message pointers in one
    /// allocation, stable readable messages and text through the first NUL
    /// in one allocation, and a disjoint writable response slot. Respect
    /// Linux-PAM ownership and free all successful responses with C `free`.
    /// Null, misaligned and out-of-range arguments are rejected locally,
    /// but alignment does not prove validity. Invalid application data
    /// prevents recording the callback fault in the transaction. Failed
    /// start and successful end must guarantee callback quiescence.
    ///
    /// Keep callback code and dependencies resident through process exit
    /// even on leaks, unwind, abandonment or uncertain teardown. Protect all
    /// copies and panic hooks. Exit the worker after the attempt, immediately
    /// after a live-handle `PAM_ABORT` (end is attempted before returning).
    ///
    /// # Errors
    /// Rejects another service or nested start locally. Reports failed start,
    /// missing output or callback faults with any cleanup outcomes.
    pub unsafe fn start(
        service: &CStr,
        user: Option<&CStr>,
        conversation: C,
    ) -> Result<Self, ClientError> {
        let nested = ACTIVE
            .try_with(|active| active.replace(true))
            .unwrap_or(true);
        let permit = (!nested).then(|| Permit);
        if nested || service != c"pamlume-probe" {
            let cause = if nested {
                Cause::InvalidState
            } else {
                Cause::InvalidService
            };
            return Err(ClientError {
                primary: Failure {
                    step: Step::Start,
                    cause,
                    native: None,
                },
                cleanup: Cleanup {
                    dispose: dispose(conversation),
                    ..Cleanup::default()
                },
            });
        }
        let raw = Box::into_raw(Box::new(State::new(conversation)));
        let descriptor = Conv {
            callback: Some(callback::<C>),
            data: raw.cast(),
        };
        let mut handle = ptr::null_mut();
        // SAFETY: Stable C strings, descriptor and writable slot. The caller
        // guarantees exclusive synchronous use and the private policy.
        let code = unsafe {
            pam_start(
                service.as_ptr(),
                user.map_or(ptr::null(), CStr::as_ptr),
                &descriptor,
                &mut handle,
            )
        };
        let success = code == Status::SUCCESS.code();
        let mut tx = Self {
            handle: if success { NonNull::new(handle) } else { None },
            state: NonNull::new(raw),
            phase: Phase::Ready,
            last: code,
            primary: None,
            cleanup: Cleanup {
                dispose: Outcome::Pending,
                ..Cleanup::default()
            },
            _permit: permit.expect("exclusive attempt"),
        };
        let fault = tx.state().returned(false);
        if tx.handle.is_none() {
            let cause = if success {
                Cause::InvalidOutput
            } else {
                Cause::Native
            };
            tx.record(Step::Start, fault.unwrap_or(cause));
            tx.dispose_state(!success);
        } else {
            tx.cleanup.end = Outcome::Pending;
            if let Some(cause) = fault {
                tx.record(Step::Start, cause);
                tx.teardown();
            }
        }
        tx.result()?;
        Ok(tx)
    }

    // Only used between calls, before disposal. No borrow spans a PAM call.
    fn state(&self) -> &State<C> {
        // SAFETY: The sole raw owner keeps the original Box alive through end.
        unsafe { self.state.expect("live callback allocation").as_ref() }
    }

    fn dispose_state(&mut self, quiescent: bool) {
        self.state().discard();
        let raw = self.state.take().expect("single disposal");
        self.cleanup.dispose = if quiescent {
            // SAFETY: Failed start or successful end. The private owner has
            // removed the handle and this consumes the original Box once.
            let state = unsafe { Box::from_raw(raw.as_ptr()) };
            dispose(state.into_handler())
        } else {
            Outcome::Retained
        };
        let failure = match self.cleanup.dispose {
            Outcome::Failed(failure) => failure,
            Outcome::Retained => DISPOSAL_FAILURE,
            _ => return,
        };
        self.primary.get_or_insert(failure);
    }

    fn result(&self) -> Result<(), ClientError> {
        match self.primary {
            None => Ok(()),
            Some(primary) => Err(ClientError {
                primary,
                cleanup: self.cleanup,
            }),
        }
    }

    fn require(&self, step: Step, allowed: bool) -> Result<(), ClientError> {
        if allowed {
            Ok(())
        } else {
            Err(ClientError {
                primary: Failure {
                    step,
                    cause: Cause::InvalidState,
                    native: None,
                },
                cleanup: self.cleanup,
            })
        }
    }

    fn record(&mut self, step: Step, cause: Cause) -> Outcome {
        self.phase = Phase::Stopped;
        let failure = Failure {
            step,
            cause,
            native: Some(self.last),
        };
        self.primary.get_or_insert(failure);
        Outcome::Failed(failure)
    }

    /// Authenticate once with zero flags.
    ///
    /// # Errors
    /// Requires a fresh transaction. Reports callback or authentication failures.
    pub fn authenticate(&mut self) -> Result<Authentication, ClientError> {
        self.require(Step::Authenticate, self.phase == Phase::Ready)?;
        self.auth()
    }

    /// Resume only after input is ready, using the original authentication flags.
    ///
    /// # Errors
    /// Requires a pending request and one answer per prompt as in [`super::Reply::Answers`].
    /// A changed or missing replay, callback fault or native failure stops the attempt.
    pub fn resume(&mut self, answers: Vec<Vec<u8>>) -> Result<Authentication, ClientError> {
        let answers = Answers(answers);
        self.require(Step::Authenticate, self.phase == Phase::Waiting)?;
        self.state().supply(answers);
        self.auth()
    }

    fn auth(&mut self) -> Result<Authentication, ClientError> {
        self.forward(Step::Authenticate)?;
        if self.phase == Phase::Waiting {
            Ok(Authentication::Pending)
        } else {
            Ok(Authentication::Complete)
        }
    }

    /// Check the account after authentication or recheck once after a change.
    ///
    /// # Errors
    /// Rejects invalid order, denial, callback faults and a second change request.
    pub fn check_account(&mut self) -> Result<Account, ClientError> {
        self.require(
            Step::Account,
            matches!(self.phase, Phase::Authenticated | Phase::Recheck),
        )?;
        self.forward(Step::Account)?;
        if self.phase == Phase::ChangeRequired {
            Ok(Account::ChangeRequired)
        } else {
            Ok(Account::Approved)
        }
    }

    /// Ask PAM to run the expired-token change phases. Recheck the account next.
    ///
    /// # Errors
    /// Requires a change request. Reports native and callback failures.
    pub fn change_expired_token(&mut self) -> Result<(), ClientError> {
        self.require(Step::ChangeToken, self.phase == Phase::ChangeRequired)?;
        self.forward(Step::ChangeToken)
    }

    /// Establish synthetic credentials once.
    ///
    /// # Errors
    /// Requires approval. Reports native and callback failures.
    pub fn establish_credentials(&mut self) -> Result<(), ClientError> {
        self.require(Step::Establish, self.phase == Phase::Approved)?;
        self.forward(Step::Establish)
    }

    /// Open the synthetic session once.
    ///
    /// # Errors
    /// Requires established credentials. Reports native and callback failures.
    pub fn open_session(&mut self) -> Result<(), ClientError> {
        self.require(Step::Open, self.phase == Phase::Established)?;
        self.forward(Step::Open)
    }

    fn forward(&mut self, step: Step) -> Result<(), ClientError> {
        let handle = self.handle.expect("validated live phase").as_ptr();
        self.state().enable(step);
        // SAFETY: Each caller checked its phase. Only the fixed operation
        // and flags can use the exclusive live handle. No state borrow spans C.
        let (code, next) = unsafe {
            match step {
                Step::Authenticate => (pam_authenticate(handle, 0), Phase::Authenticated),
                Step::Account => (pam_acct_mgmt(handle, 0), Phase::Approved),
                Step::ChangeToken => (
                    pam_chauthtok(handle, PAM_CHANGE_EXPIRED_AUTHTOK),
                    Phase::Recheck,
                ),
                Step::Establish => (pam_setcred(handle, PAM_ESTABLISH_CRED), Phase::Established),
                Step::Open => (pam_open_session(handle, 0), Phase::Open),
                _ => unreachable!("forward operations only"),
            }
        };
        self.last = code;
        let status = Status::try_from(self.last);
        let acquisition = if status == Ok(Status::SUCCESS) {
            Outcome::Pending
        } else {
            Outcome::Uncertain
        };
        match step {
            Step::Establish => self.cleanup.delete = acquisition,
            Step::Open => self.cleanup.close = acquisition,
            _ => {}
        }
        let incomplete = step == Step::Authenticate && status == Ok(Status::INCOMPLETE);
        if let Some(cause) = self.state().returned(incomplete) {
            self.record(step, cause);
        } else if status == Ok(Status::SUCCESS) {
            self.phase = next;
        } else if incomplete {
            self.phase = Phase::Waiting;
        } else if step == Step::Account
            && self.phase == Phase::Authenticated
            && status == Ok(Status::NEW_AUTHTOK_REQD)
        {
            self.phase = Phase::ChangeRequired;
        } else {
            self.record(step, Cause::Native);
        }
        if status == Ok(Status::ABORT) {
            self.teardown();
        }
        self.result()
    }

    /// Attempt one quiet close. Finish still handles credential deletion and end.
    ///
    /// # Errors
    /// Requires an open session. Reports native failure or refused interaction.
    pub fn close_session(&mut self) -> Result<(), ClientError> {
        self.require(Step::Close, self.phase == Phase::Open)?;
        self.phase = Phase::Closed;
        self.close();
        if self.last == Status::ABORT.code() {
            self.teardown();
        }
        self.result()
    }

    fn cleanup_result(&mut self, step: Step, code: i32) -> Outcome {
        self.last = code;
        if let Some(cause) = self.state().returned(false) {
            self.record(step, cause)
        } else if code != Status::SUCCESS.code() {
            self.record(step, Cause::Native)
        } else {
            Outcome::Success
        }
    }

    fn close(&mut self) {
        self.cleanup.close = Outcome::Skipped;
        let handle = self.handle.expect("open session");
        // SAFETY: The live exclusive handle owes one close. Interaction is disabled.
        let code = unsafe { pam_close_session(handle.as_ptr(), 0) };
        self.cleanup.close = self.cleanup_result(Step::Close, code);
    }

    fn teardown(&mut self) {
        let Some(handle) = self.handle else {
            return;
        };
        self.state().discard();
        if self.cleanup.close == Outcome::Pending {
            self.close();
        }
        if self.cleanup.delete == Outcome::Pending {
            self.cleanup.delete = Outcome::Skipped;
            // Only the qualified fixture permits deletion after SESSION_ERR.
            if matches!(
                Status::try_from(self.last),
                Ok(Status::SUCCESS | Status::SESSION_ERR)
            ) {
                // SAFETY: Establish succeeded and no unsafe dispatch is pending.
                let code = unsafe { pam_setcred(handle.as_ptr(), PAM_DELETE_CRED) };
                self.cleanup.delete = self.cleanup_result(Step::Delete, code);
            }
        }
        self.handle = None;
        // SAFETY: Consume the live handle exactly once with the last native
        // status. Keep callback storage alive and disabled through the call.
        let code = unsafe { pam_end(handle.as_ptr(), self.last) };
        self.cleanup.end = self.cleanup_result(Step::End, code);
        self.dispose_state(code == Status::SUCCESS.code());
    }

    /// End the attempt, reporting the first failure and all cleanup outcomes.
    ///
    /// # Errors
    /// Finishing before approval counts as cancellation. Any earlier failure
    /// or failed cleanup also yields an error. During an outer unwind the
    /// handler is retained to avoid running its destructor. If no earlier
    /// step failed, this reports [`Cause::Disposal`] at [`Step::Dispose`].
    pub fn finish(self) -> Result<(), ClientError> {
        let cancelled = !matches!(
            self.phase,
            Phase::Approved | Phase::Established | Phase::Open | Phase::Closed
        );
        self.complete(cancelled)
    }

    /// Abandon the attempt, discarding outstanding input without replay.
    ///
    /// # Errors
    /// Always reports cancellation or a prior failure, with cleanup outcomes.
    pub fn cancel(self) -> Result<(), ClientError> {
        self.complete(true)
    }

    fn complete(mut self, cancel: bool) -> Result<(), ClientError> {
        if cancel {
            self.primary.get_or_insert(Failure {
                step: Step::Finish,
                cause: Cause::Cancelled,
                native: None,
            });
        }
        self.teardown();
        self.result()
    }
}

impl<C: Conversation + 'static> Drop for Transaction<C> {
    fn drop(&mut self) {
        self.teardown();
    }
}
