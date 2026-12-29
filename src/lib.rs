// SPDX-License-Identifier: MIT OR Apache-2.0
// Choose either license. See LICENSE-MIT and LICENSE-APACHE in this revision.

//! Service groups and callback inputs for Linux-PAM modules.
//!
//! Pamlume v0.1.0 has runtime evidence for four x86-64 glibc builds.
//! Installation and hardware trials with Irlume cover only the Arch and
//! Fedora families. See the [support table](#v010) for
//! exact versions and exclusions.
//!
//! Implement every method of each chosen group: [`Authentication`], [`Account`],
//! [`Session`] or [`Password`]. Calls can repeat and groups can run in any order.
//! Each call borrows the application's transaction and argument bytes for that
//! callback only. Return an explicit [`Status`] for success or failure. Dispatch
//! passes it through unchanged and never retries.
//!
//! Use [`export_module!`] once in the consumer `cdylib` to select the groups
//! Linux-PAM can call. The generated C entry points forward all four arguments
//! unchanged to this version's unsafe dispatch helpers. Additional trait
//! implementations do not add exports.
//!
//! # Native caller requirements
//!
//! A non-null handle must identify a live Linux-PAM transaction with no
//! concurrent or recursive use. For a positive count, a non-null vector must
//! hold that many initialized, aligned pointers in one readable allocation.
//! Each non-null element must point to a readable, NUL-terminated string.
//! Keep this storage unchanged until return, independent of tokens, PAM
//! environment entries and module data the handler may replace or remove.
//! A zero count permits a null vector.
//!
//! Use the entry matching the native operation. Only `pam_sm_authenticate`
//! permits the authentication token methods. Only `pam_sm_chauthtok`
//! permits [phase-specific password operations](PasswordAccess).
//! Keep PAM-owned strings readable and immutable throughout each reader,
//! with no re-entry even from destructors or panic hooks. Keep prompts, assignment inputs and conversation allocations
//! independent of items that may be overwritten or freed. Leave disposal of
//! PAM's token to PAM. Callers must protect their own inputs and any copies
//! they make of [`AuthToken::expose_bytes`], [`OldPassword::expose_bytes`],
//! [`NewPassword::expose_bytes`] or [`Reply::expose_bytes`].
//!
//! [`Context::set_data`] and [`Context::with_data`] are unsafe. A data name
//! carries no type information. Before even a lookup expected to miss, prove
//! exclusive control of all readers and writers for the entire transaction,
//! exact type and pointer provenance, and continuous residency of the code
//! and all dependencies until final cleanup returns. Never reload handlers.
//! Keep the service fixed unless the application and every handler meet the
//! [final-dispatch conditions](Context::set_data). After any such assignment
//! attempt, even a failed or identical one, limit the datum to inspection,
//! discard and quiet cleanup. Neither it nor the prior identity may justify
//! any effect. Unrelated handlers may return independent statuses. The
//! application must go directly to `pam_end` when that dispatch returns.
//! Pamlume cannot detect the attempt or pin the module.
//!
//! [`Context::acquire_user`], [`Context::acquire_token`],
//! [`PasswordAccess::acquire_old`], [`PasswordAccess::acquire_new`],
//! [`Context::prompt`], [`Context::converse`], [`Context::info`] and
//! [`Context::error`] can invoke the application's conversation. Keep
//! the handle's active `PAM_CONV` item aligned and initialized, with a
//! valid callback and application data throughout the transaction.
//! Linux-PAM copies the `pam_conv` descriptor at `pam_start`. Never
//! re-enter the handle, retain or change borrowed messages or pointers,
//! or unwind across C.
//!
//! Success requires a non-null, aligned, writable array containing one
//! initialized `pam_response` per message in order, with zero response
//! codes. Supply a non-null string for each input. [`Context::converse`]
//! requires null for display slots. For [`Context::info`] and
//! [`Context::error`], Linux-PAM frees any returned display string.
//! Every non-null string, even an unexpected one, must be writable and
//! readable through the first NUL. Each string and the array must occupy
//! separate, contiguous allocations within `isize::MAX` bytes. Transfer
//! only original bases compatible with C `free` and relinquish all access.
//! Failure and pending input require application cleanup and no output.
//!
//! [`Context::prompt`] defensively reports [`Error::InvalidOutput`] for a
//! missing successful string. Linux-PAM releases the helper's array and
//! Pamlume releases the returned string. [`Context::converse`] owns and
//! disposes of the entire successful response, even if metadata or null
//! checks fail. Such checks cannot detect invalid native storage.
//! Linux-PAM manages responses for the remaining helpers.
//!
//! # Dispatch failures
//!
//! Dispatch checks the handle and arguments before decoding flags. A null
//! handle, negative count, invalid vector extent, missing or misaligned vector
//! for a positive count, or null element yields [`Status::SERVICE_ERR`].
//! A missing or conflicting credential operation yields [`Status::CRED_ERR`],
//! and an invalid password phase yields [`Status::SERVICE_ERR`]. In each case
//! dispatch skips the handler. These checks cannot validate arbitrary pointers.
//!
//! Dispatch returns [`Status::SYSTEM_ERR`] for an ordinary Rust unwind during
//! conversion, the handler or local cleanup. The host's panic hook can run
//! before each catch. Pamlume never replaces it or logs the payload. After the
//! first unwind ends, dispatch drops its payload under a separate guard. If
//! that drop panics, the second payload and its resources leak deliberately.
//! This policy cannot undo side effects or determine the PAM stack result.
//! The separate module data cleanup callback applies the same unwind and
//! payload guards but returns no status. It cannot undo replacement.
//!
//! Recovery excludes invalid pointers, foreign exceptions, aborts (including
//! allocation aborts and `panic = "abort"`) and panics during active unwinding.

#![doc = include_str!("../docs/support.md")]
#![doc = include_str!("../docs/testing.md")]

// Keep the standalone fixture's imports valid when compiled inside this crate.
#[cfg(feature = "test-support")]
extern crate self as pamlume;

#[cfg(feature = "client")]
pub mod client;
mod context;
mod dispatch;
mod errors;
mod flags;
mod interaction;
mod module;
mod native;
mod status;

/// Scripted user and display interactions and ordered message comparisons for synthetic tests.
#[cfg(feature = "test-support")]
#[path = "../tests/support/script.rs"]
pub mod test_support;

pub use context::{
    Arguments, AuthToken, Context, ConversationError, DiagnosticLevel, Echo, EnvError, Message,
    MessageOutcome, NewPassword, OldPassword, PasswordAccess, PasswordError, PromptOutcome,
    Replies, Reply, TokenAcquisition, TokenError, UserAcquisition,
};
pub use flags::{
    AccountFlags, AuthFlags, CredentialFlags, CredentialOperation, PasswordFlags, PasswordPhase,
    SessionFlags,
};
pub use interaction::{DisplaySink, UserSource};
pub use module::{Account, Authentication, Password, Session};
pub use status::{Error, Status};

/// Dispatch helpers for generated entry points in this version of Pamlume.
#[doc(hidden)]
pub mod __private {
    pub use crate::dispatch::{
        authenticate, change_token, check_account, close_session, open_session, set_credentials,
    };
    pub use core::ffi::{c_char, c_int, c_void};
    pub use core::{compile_error, concat, stringify};
}
