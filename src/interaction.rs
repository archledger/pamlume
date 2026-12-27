// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{Context, Error, MessageOutcome, UserAcquisition};
use std::ffi::CStr;

/// Obtains unverified usernames for a consumer's policy decision.
///
/// A name, even a nonempty one, provides no proof of identity.
pub trait UserSource {
    /// Requests a name once, respecting silence as in [`Context::acquire_user`].
    /// A pending request leaves deferral to the caller.
    ///
    /// # Errors
    ///
    /// Returns the lookup or conversation error, including unknown status
    /// codes and invalid output.
    fn acquire_user(&mut self, prompt: Option<&CStr>) -> Result<UserAcquisition, Error>;
}

impl UserSource for Context<'_> {
    fn acquire_user(&mut self, prompt: Option<&CStr>) -> Result<UserAcquisition, Error> {
        Context::acquire_user(self, prompt)
    }
}

/// Sends display-only messages without collecting a reply.
///
/// Silence suppresses delivery. An accepted message may never be shown.
pub trait DisplaySink {
    /// Sends one literal informational message as in [`Context::info`].
    ///
    /// # Errors
    ///
    /// Returns the conversation error, including unknown status codes.
    fn info(&mut self, message: &CStr) -> Result<MessageOutcome, Error>;

    /// Sends one literal error message as in [`Context::error`].
    ///
    /// # Errors
    ///
    /// Returns the conversation error, including unknown status codes.
    fn error(&mut self, message: &CStr) -> Result<MessageOutcome, Error>;
}

impl DisplaySink for Context<'_> {
    fn info(&mut self, message: &CStr) -> Result<MessageOutcome, Error> {
        Context::info(self, message)
    }

    fn error(&mut self, message: &CStr) -> Result<MessageOutcome, Error> {
        Context::error(self, message)
    }
}
