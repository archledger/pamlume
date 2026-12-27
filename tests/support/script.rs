// SPDX-License-Identifier: MIT OR Apache-2.0
// Synthetic inputs only. Never store or print the caller's arguments.

use pamlume::{DisplaySink, Error, MessageOutcome, UserAcquisition, UserSource};
use std::collections::VecDeque;
use std::ffi::CStr;

/// One expected operation and its scripted result. Use only synthetic values.
pub enum Step {
    /// Acquire a user with the exact optional prompt, comparing its bytes when present.
    User(Option<&'static CStr>, Result<UserAcquisition, Error>),
    /// Send an informational message, ignoring its text.
    Info(Result<MessageOutcome, Error>),
    /// Send an error message, ignoring its text.
    Error(Result<MessageOutcome, Error>),
}

/// Replays synthetic [`UserSource`] and [`DisplaySink`] operations in order.
///
/// Each call consumes one step. A pending outcome leaves resumption to the caller.
/// The script holds the expected prompts and scripted results until their steps
/// are consumed or dropped. It ignores submitted display text. Call
/// [`finish`](Self::finish) to check that every step was consumed.
///
/// # Panics
///
/// A user or display call panics with `extra operation` when the queue is empty,
/// or `unexpected operation` when the operation or optional prompt differs.
pub struct Script {
    steps: VecDeque<Step>,
    calls: usize,
}

impl Script {
    /// Queues the given steps in iteration order.
    pub fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            calls: 0,
        }
    }

    fn next(&mut self) -> Step {
        self.calls += 1;
        self.steps.pop_front().expect("extra operation")
    }

    /// Returns the number of user and display calls attempted so far.
    pub fn calls(&self) -> usize {
        self.calls
    }

    /// Consumes the script and checks that every step was used.
    ///
    /// # Panics
    ///
    /// Panics with `missing operation` if any steps remain.
    pub fn finish(self) {
        assert!(self.steps.is_empty(), "missing operation");
    }
}

impl UserSource for Script {
    fn acquire_user(&mut self, prompt: Option<&CStr>) -> Result<UserAcquisition, Error> {
        match self.next() {
            Step::User(expected, outcome) if prompt == expected => outcome,
            _ => panic!("unexpected operation"),
        }
    }
}

impl DisplaySink for Script {
    fn info(&mut self, _: &CStr) -> Result<MessageOutcome, Error> {
        match self.next() {
            Step::Info(outcome) => outcome,
            _ => panic!("unexpected operation"),
        }
    }

    fn error(&mut self, _: &CStr) -> Result<MessageOutcome, Error> {
        match self.next() {
            Step::Error(outcome) => outcome,
            _ => panic!("unexpected operation"),
        }
    }
}
