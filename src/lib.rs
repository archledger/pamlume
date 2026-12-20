// SPDX-License-Identifier: GPL-3.0-or-later
// You may redistribute and modify Pamlume under the GNU GPL version 3
// or, at your option, any later version. See COPYING for terms and warranty.

//! Callback inputs, flags and status codes for Linux-PAM service modules.
//!
//! This provisional API targets isolated tests on x86-64 Linux with glibc
//! and Linux-PAM 1.7.3. It has no production qualification.

mod context;
mod flags;
mod native;
mod status;

pub use context::{Arguments, Context};
pub use flags::{
    AccountFlags, AuthFlags, CredentialFlags, CredentialOperation, PasswordFlags, PasswordPhase,
    SessionFlags,
};
pub use status::{Error, Status};
