// SPDX-License-Identifier: MIT OR Apache-2.0
// Synthetic inputs only. Never store or print the caller's arguments.

use pamlume::{DisplaySink, Error, Message, MessageOutcome, UserAcquisition, UserSource};
use std::collections::VecDeque;
use std::ffi::CStr;

/// Compares the styles and exact text bytes of two synthetic message batches in order.
///
/// # Panics
///
/// Reports unequal counts or the one-based position of the first style or text
/// difference. Message contents are omitted.
///
/// ```
/// use pamlume::{test_support::assert_messages, Message};
///
/// let prompt = c"Label?".to_owned();
/// let actual = [Message::Info(c"Ready"), Message::EchoOn(&prompt)];
/// assert_messages(&actual, &[Message::Info(c"Ready"), Message::EchoOn(c"Label?")]);
/// ```
#[track_caller]
pub fn assert_messages(actual: &[Message<'_>], expected: &[Message<'_>]) {
    if actual.len() != expected.len() {
        panic!(
            "wrong message count (expected {}, got {})",
            expected.len(),
            actual.len()
        );
    }
    for (index, pair) in actual.iter().zip(expected).enumerate() {
        let (actual_text, expected_text) = match pair {
            (Message::Info(a), Message::Info(b))
            | (Message::Error(a), Message::Error(b))
            | (Message::EchoOn(a), Message::EchoOn(b))
            | (Message::EchoOff(a), Message::EchoOff(b)) => (a, b),
            _ => panic!("unexpected style at message {}", index + 1),
        };
        if actual_text != expected_text {
            panic!("unexpected text at message {}", index + 1);
        }
    }
}

/// One expected operation and its scripted result. Use only synthetic values.
pub enum Step {
    /// Acquire a user with the exact optional prompt, comparing its bytes when present.
    User(Option<&'static CStr>, Result<UserAcquisition, Error>),
    /// Send an informational message.
    Info(Result<MessageOutcome, Error>),
    /// Send an error message.
    Error(Result<MessageOutcome, Error>),
}

/// One synthetic operation for [`Script::from_expectations`].
pub enum Expectation {
    /// Check the exact optional prompt for a user call. For display calls,
    /// check only the style.
    Step(Step),
    /// Require an informational message with these exact bytes.
    Info(&'static CStr, Result<MessageOutcome, Error>),
    /// Require an error message with these exact bytes.
    Error(&'static CStr, Result<MessageOutcome, Error>),
}

/// Replays synthetic [`UserSource`] and [`DisplaySink`] operations in order.
///
/// Each call consumes one step. A pending outcome leaves resumption to the caller.
/// The script holds the expected prompts, optional display texts and scripted
/// results until their steps are consumed or dropped. Use [`run`](Self::run)
/// to check completion when a policy returns, or call [`finish`](Self::finish)
/// after driving the script manually.
///
/// # Panics
///
/// A user or display call panics with `extra operation` when the queue is empty,
/// or `unexpected operation` when the operation, optional prompt or expected
/// display text differs. Both `run` and `finish` panic with `missing operation`
/// if steps remain at the completion check. Use [`with_step_numbers`](Self::with_step_numbers)
/// to append the position to these messages.
pub struct Script {
    steps: VecDeque<(Step, Option<&'static CStr>)>,
    calls: usize,
    step_numbers: bool,
}

impl Script {
    /// Queues the given steps in iteration order, ignoring display text.
    pub fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().map(|step| (step, None)).collect(),
            calls: 0,
            step_numbers: false,
        }
    }

    /// Checks display text only for [`Expectation::Info`] and [`Expectation::Error`].
    /// Each call must match before the script returns its result, even when
    /// the request fails, stays pending or is silenced.
    ///
    /// # Examples
    ///
    /// Enable the `test-support` feature for this example.
    ///
    /// ```
    /// use pamlume::test_support::{Expectation, Script, Step};
    /// use pamlume::{DisplaySink, MessageOutcome::Accepted};
    ///
    /// let mut script = Script::from_expectations([
    ///     Expectation::Step(Step::Info(Ok(Accepted))),
    ///     Expectation::Error(c"Stopped", Ok(Accepted)),
    /// ]);
    /// assert_eq!(script.info(c"50%"), Ok(Accepted));
    /// assert_eq!(script.error(c"Stopped"), Ok(Accepted));
    /// script.finish();
    /// ```
    pub fn from_expectations(expectations: impl IntoIterator<Item = Expectation>) -> Self {
        let steps = expectations
            .into_iter()
            .map(|expectation| match expectation {
                Expectation::Step(step) => (step, None),
                Expectation::Info(text, result) => (Step::Info(result), Some(text)),
                Expectation::Error(text, result) => (Step::Error(result), Some(text)),
            });
        Self {
            steps: steps.collect(),
            calls: 0,
            step_numbers: false,
        }
    }

    /// Queues one synthetic text for each [`Step::Info`] or [`Step::Error`] in
    /// order. [`Step::User`] consumes no text.
    ///
    /// Each display call checks the style and exact C string bytes before
    /// returning the scripted result, even for silent, pending or failed calls.
    /// This checks only the request. It cannot establish delivery to a user.
    ///
    /// # Panics
    ///
    /// Construction panics with `missing display text` for too few texts or
    /// `extra display text` for too many. A mismatched display call panics
    /// with `unexpected operation`.
    #[track_caller]
    pub fn new_with_display_text(
        steps: impl IntoIterator<Item = Step>,
        texts: impl IntoIterator<Item = &'static CStr>,
    ) -> Self {
        let mut texts = texts.into_iter();
        let mut queue = VecDeque::new();
        for step in steps {
            let text = match step {
                Step::User(..) => None,
                Step::Info(_) | Step::Error(_) => Some(texts.next().expect("missing display text")),
            };
            queue.push_back((step, text));
        }
        assert!(texts.next().is_none(), "extra display text");
        Self {
            steps: queue,
            calls: 0,
            step_numbers: false,
        }
    }

    /// Appends the one-based call number to operation panics. A missing
    /// operation names the first unused step. Enabling this again preserves
    /// progress, including each explicit retry after a pending result.
    ///
    /// # Examples
    ///
    /// Enable the `test-support` feature for this example.
    ///
    /// ```
    /// use pamlume::test_support::{Script, Step};
    /// use pamlume::{DisplaySink, MessageOutcome};
    ///
    /// let script = Script::new([Step::Info(Ok(MessageOutcome::Accepted))])
    ///     .with_step_numbers();
    /// // Skipping the call would panic with "missing operation at step 1".
    /// script.run(|sink| assert_eq!(sink.info(c"notice"), Ok(MessageOutcome::Accepted)));
    /// ```
    #[must_use]
    pub fn with_step_numbers(mut self) -> Self {
        self.step_numbers = true;
        self
    }

    #[track_caller]
    fn fail(&self, message: &'static str, step: usize) -> ! {
        // Copied fixtures may use Rust 2018, where panic! treats a lone string literally.
        if self.step_numbers {
            std::panic::panic_any(format!("{message} at step {step}"));
        }
        std::panic::panic_any(message);
    }

    #[track_caller]
    fn next(&mut self) -> (Step, Option<&'static CStr>) {
        self.calls += 1;
        match self.steps.pop_front() {
            Some(step) => step,
            None => self.fail("extra operation", self.calls),
        }
    }

    /// Returns the number of user and display calls attempted so far.
    pub fn calls(&self) -> usize {
        self.calls
    }

    /// Calls `policy` once, checks completion with [`finish`](Self::finish),
    /// then returns the policy's result unchanged.
    ///
    /// The check runs on every normal return, including `Err` returned via `?`.
    /// The policy must explicitly resume any pending operations it expects.
    ///
    /// # Panics
    ///
    /// Panics with `missing operation` if steps remain when `policy` returns.
    /// If `policy` panics, the panic propagates without a completion check.
    ///
    /// # Examples
    ///
    /// Enable the `test-support` feature for this example.
    ///
    /// ```
    /// use pamlume::test_support::{Script, Step};
    /// use pamlume::{DisplaySink, MessageOutcome};
    ///
    /// let script = Script::new([Step::Info(Ok(MessageOutcome::Accepted))]);
    /// let outcome = script.run(|sink| sink.info(c"notice"));
    /// assert_eq!(outcome, Ok(MessageOutcome::Accepted));
    /// ```
    #[track_caller]
    pub fn run<T>(mut self, policy: impl FnOnce(&mut Self) -> T) -> T {
        let result = policy(&mut self);
        self.finish();
        result
    }

    /// Calls `policy` once and checks that it attempted exactly one operation.
    /// Keep the same script in place because the check compares its call count before and after `policy`.
    ///
    /// Returns the result unchanged, including an `Err` returned via `?`.
    /// Resume pending operations explicitly. Use [`finish`](Self::finish) or
    /// an enclosing [`run`](Self::run) to check that the whole script was used.
    ///
    /// # Panics
    ///
    /// Panics with `missing operation in run_step` for zero calls or
    /// `extra operation in run_step` for multiple calls on normal return.
    /// Panics from the policy or script propagate without a count check.
    ///
    /// # Examples
    ///
    /// Enable the `test-support` feature for this example.
    ///
    /// ```
    /// use pamlume::test_support::{Script, Step};
    /// use pamlume::{DisplaySink, MessageOutcome::{Accepted, Pending}};
    ///
    /// let mut script = Script::new([Step::Info(Ok(Pending)), Step::Info(Ok(Accepted))]);
    /// let notify = |sink: &mut Script| sink.info(c"notice");
    /// assert_eq!(script.run_step(notify), Ok(Pending));
    /// assert_eq!(script.run_step(notify), Ok(Accepted));
    /// script.finish();
    /// ```
    #[track_caller]
    pub fn run_step<T>(&mut self, policy: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.calls();
        let result = policy(self);
        match self.calls().saturating_sub(before) {
            0 => self.fail("missing operation in run_step", before + 1),
            1 => result,
            _ => self.fail("extra operation in run_step", before + 2),
        }
    }

    /// Consumes the script and checks that every step was used.
    ///
    /// # Panics
    ///
    /// Panics with `missing operation` if any steps remain.
    #[track_caller]
    pub fn finish(self) {
        if !self.steps.is_empty() {
            self.fail("missing operation", self.calls + 1);
        }
    }
}

impl UserSource for Script {
    #[track_caller]
    fn acquire_user(&mut self, prompt: Option<&CStr>) -> Result<UserAcquisition, Error> {
        match self.next() {
            (Step::User(expected, outcome), _) if prompt == expected => outcome,
            _ => self.fail("unexpected operation", self.calls),
        }
    }
}

impl DisplaySink for Script {
    #[track_caller]
    fn info(&mut self, message: &CStr) -> Result<MessageOutcome, Error> {
        match self.next() {
            (Step::Info(outcome), text) if text.is_none_or(|expected| message == expected) => {
                outcome
            }
            _ => self.fail("unexpected operation", self.calls),
        }
    }

    #[track_caller]
    fn error(&mut self, message: &CStr) -> Result<MessageOutcome, Error> {
        match self.next() {
            (Step::Error(outcome), text) if text.is_none_or(|expected| message == expected) => {
                outcome
            }
            _ => self.fail("unexpected operation", self.calls),
        }
    }
}
