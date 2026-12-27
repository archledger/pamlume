// SPDX-License-Identifier: MIT OR Apache-2.0
// Synthetic inputs only. Never store or print the caller's arguments.

use pamlume::{DisplaySink, Error, MessageOutcome, UserAcquisition, UserSource};
use std::collections::VecDeque;
use std::ffi::CStr;

pub enum Step {
    User(Option<&'static CStr>, Result<UserAcquisition, Error>),
    Info(Result<MessageOutcome, Error>),
    Error(Result<MessageOutcome, Error>),
}

pub struct Script {
    steps: VecDeque<Step>,
    calls: usize,
}

impl Script {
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

    pub fn calls(&self) -> usize {
        self.calls
    }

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
