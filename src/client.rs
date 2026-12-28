// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in client for a single synthetic Linux-PAM 1.7.3 fixture.
//!
//! See [`Transaction::start`] for the required isolation, callback and
//! process lifetime guarantees. Authentication alone never approves access.
//! Observe teardown with [`Transaction::finish`] even on failure.

mod conversation;
#[cfg(feature = "test-support")]
mod test_support;
mod transaction;

#[cfg(feature = "test-support")]
pub use test_support::assert_auth_reply;
pub use transaction::Transaction;

/// One synchronous application conversation, owned for the whole attempt.
///
/// # Try a synthetic batch offline
///
/// Call [`respond`](Self::respond) directly. Match the whole batch before
/// answering. Only prompts get answers, in the order they appear.
/// [`Reply::Pending`] here is just a handler decision. This example never
/// starts a transaction or tests native waiting or resumption.
///
/// ```
/// use pamlume::client::{Conversation, Message, Reply, Style::*};
///
/// struct Demo;
///
/// impl Conversation for Demo {
///     fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
///         match messages {
///             [
///                 Message { style: Info, text: b"Demo" },
///                 Message { style: EchoOn, text: b"Color" },
///                 Message { style: Error, text: b"Try again" },
///                 Message { style: EchoOff, text: b"Shape" },
///             ] => Reply::Answers(vec![b"blue".to_vec(), b"circle".to_vec()]),
///             [Message { style: EchoOff, text: b"Later" }] => Reply::Pending,
///             _ => Reply::Cancel,
///         }
///     }
/// }
///
/// let mut demo = Demo;
/// let mut batch = [
///     Message { style: Info, text: b"Demo" },
///     Message { style: EchoOn, text: b"Color" },
///     Message { style: Error, text: b"Try again" },
///     Message { style: EchoOff, text: b"Shape" },
/// ];
/// let Reply::Answers(answers) = demo.respond(&batch) else {
///     panic!("expected answers");
/// };
/// assert!(answers == [b"blue".to_vec(), b"circle".to_vec()], "wrong answers");
///
/// let later = [Message { style: EchoOff, text: b"Later" }];
/// assert!(matches!(demo.respond(&later), Reply::Pending));
/// batch[3].text = b"Unknown";
/// assert!(matches!(demo.respond(&batch), Reply::Cancel));
/// ```
pub trait Conversation {
    /// Answer one complete batch. Protect any copies you make of these bytes.
    /// Do not reenter PAM, retain native pointers or log sensitive input.
    fn respond(&mut self, messages: &[Message<'_>]) -> Reply;
}

/// A message valid only during the callback.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    /// How the application should present this message.
    pub style: Style,
    /// Literal bytes before the terminating NUL, possibly non-UTF-8.
    pub text: &'a [u8],
}

/// Linux-PAM text message style.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Style {
    /// Request hidden input.
    EchoOff,
    /// Request visible input.
    EchoOn,
    /// Display information.
    Info,
    /// Display an error.
    Error,
}

/// A decision for the entire batch. No partial deliveries.
pub enum Reply {
    /// One answer per prompt, in order, omitting display messages.
    /// Each may contain 0–511 bytes without NUL. Protect all other copies.
    Answers(Vec<Vec<u8>>),
    /// Request a wait during resumable authentication.
    Pending,
    /// Stop this attempt.
    Cancel,
}

/// Successful authentication dispatch or a qualified wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authentication {
    /// Check the account separately before any session operations.
    Complete,
    /// Wait for input, then call [`Transaction::resume`] or cancel.
    Pending,
}

/// Result of checking the synthetic account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Account {
    /// May establish synthetic credentials.
    Approved,
    /// Change the expired token and check the account again, or cancel.
    ChangeRequired,
}

/// Operation at which an attempt failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Start a transaction.
    Start,
    /// Authenticate or resume authentication.
    Authenticate,
    /// Check or recheck the account.
    Account,
    /// Change the expired token.
    ChangeToken,
    /// Establish credentials.
    Establish,
    /// Open a session.
    Open,
    /// Close the session.
    Close,
    /// Delete credentials.
    Delete,
    /// End the native transaction.
    End,
    /// Destroy the conversation.
    Dispose,
    /// Finish or cancel the attempt.
    Finish,
}

/// Why the operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cause {
    /// Unexpected native status, including an unknown integer.
    Native,
    /// Operation out of order or nested start. No native operation attempted.
    InvalidState,
    /// Service differs from the exact fixture name.
    InvalidService,
    /// Start succeeded without a usable handle.
    InvalidOutput,
    /// Explicit cancellation or finish before account approval.
    Cancelled,
    /// Callback fault, refused interaction or unmatched wait.
    Conversation,
    /// The conversation destructor unwound or the handler was retained during a panic.
    Disposal,
}

/// Local diagnosis with the original native return value, even on masked failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    /// Operation that failed.
    pub step: Step,
    /// Local or native reason.
    pub cause: Cause,
    /// Exact native result, if called. Decode known codes via [`crate::Status::try_from`].
    pub native: Option<i32>,
}

/// Outcome of an individual cleanup obligation.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// No obligation acquired.
    #[default]
    NotRequired,
    /// Acquired but not yet attempted.
    Pending,
    /// Known obligation left unresolved because dispatch could not safely continue.
    Skipped,
    /// Failed acquisition may have partial effects. No compensation attempted.
    Uncertain,
    /// Completed without a callback fault.
    Success,
    /// Attempted once and unresolved.
    Failed(Failure),
    /// Disabled callback storage deliberately kept until process exit.
    Retained,
}

/// Teardown outcomes in attempt order, including any explicit close.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cleanup {
    /// Session close.
    pub close: Outcome,
    /// Credential deletion.
    pub delete: Outcome,
    /// Native transaction end.
    pub end: Outcome,
    /// Conversation destruction.
    pub dispose: Outcome,
}

/// Snapshot at failure. Finish for the final teardown report.
///
/// Inspect [`Self::cleanup`] for individual outcomes. `Display` shows only the
/// primary step and cause. Keep the operation result too, because a local
/// [`Cause::InvalidState`] rejection is never recorded as the transaction's
/// first failure.
///
/// # Examples
///
/// This compile-only example takes a synthetic transaction with credentials
/// already established. Propagating an open error with `?` would return before
/// [`Transaction::finish`]. `Drop` cannot report how cleanup went.
///
/// ```no_run
/// use pamlume::client::{ClientError, Conversation, Transaction};
///
/// fn open_and_finish<C: Conversation + 'static>(
///     mut tx: Transaction<C>,
/// ) -> (Result<(), ClientError>, Result<(), ClientError>) {
///     let opened = tx.open_session();
///     let finished = tx.finish();
///     (opened, finished)
/// }
/// ```
///
/// In the qualified fixture, an open failure with `PAM_SESSION_ERR` stays
/// primary in both errors. Close remains [`Outcome::Uncertain`]. Deletion is
/// pending at open, and the final report shows whether it succeeded or failed.
/// Never assume deletion is safe after an open failure on another stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientError {
    /// First failure, or the current local misuse if an operation was rejected.
    pub primary: Failure,
    /// Individual outcomes observed so far.
    pub cleanup: Cleanup,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "client {:?} failed ({:?})",
            self.primary.step, self.primary.cause
        )
    }
}
impl std::error::Error for ClientError {}
