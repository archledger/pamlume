// SPDX-License-Identifier: MIT OR Apache-2.0

use std::ffi::c_int;

/// A recognized Linux-PAM return code.
///
/// `Status::try_from` accepts success and failure codes alike. An unrecognized
/// code returns [`Error::UnknownStatus`] with the original integer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status(c_int);

impl Status {
    /// The operation succeeded.
    pub const SUCCESS: Self = Self(0);
    /// The module could not be loaded.
    pub const OPEN_ERR: Self = Self(1);
    /// The requested symbol was missing.
    pub const SYMBOL_ERR: Self = Self(2);
    /// The service module reported an error.
    pub const SERVICE_ERR: Self = Self(3);
    /// A system operation failed.
    pub const SYSTEM_ERR: Self = Self(4);
    /// A memory buffer operation failed.
    pub const BUF_ERR: Self = Self(5);
    /// Access was denied.
    pub const PERM_DENIED: Self = Self(6);
    /// Authentication failed.
    pub const AUTH_ERR: Self = Self(7);
    /// Credentials were insufficient to access authentication data.
    pub const CRED_INSUFFICIENT: Self = Self(8);
    /// Authentication information was unavailable.
    pub const AUTHINFO_UNAVAIL: Self = Self(9);
    /// The service did not recognize the user.
    pub const USER_UNKNOWN: Self = Self(10);
    /// The retry limit was reached.
    pub const MAXTRIES: Self = Self(11);
    /// The user needs a new authentication token.
    pub const NEW_AUTHTOK_REQD: Self = Self(12);
    /// The account expired.
    pub const ACCT_EXPIRED: Self = Self(13);
    /// Session handling failed.
    pub const SESSION_ERR: Self = Self(14);
    /// User credentials were unavailable.
    pub const CRED_UNAVAIL: Self = Self(15);
    /// User credentials expired.
    pub const CRED_EXPIRED: Self = Self(16);
    /// The credential operation failed.
    pub const CRED_ERR: Self = Self(17);
    /// The module has no data for the requested key.
    pub const NO_MODULE_DATA: Self = Self(18);
    /// The conversation failed.
    pub const CONV_ERR: Self = Self(19);
    /// The authentication token could not be changed.
    pub const AUTHTOK_ERR: Self = Self(20);
    /// The existing authentication token could not be recovered.
    pub const AUTHTOK_RECOVERY_ERR: Self = Self(21);
    /// The authentication token is locked.
    pub const AUTHTOK_LOCK_BUSY: Self = Self(22);
    /// The service has disabled authentication token aging.
    pub const AUTHTOK_DISABLE_AGING: Self = Self(23);
    /// A preliminary check failed and may be retried.
    pub const TRY_AGAIN: Self = Self(24);
    /// Disregard this module's contribution to the stack result.
    pub const IGNORE: Self = Self(25);
    /// A critical error requires aborting the operation.
    pub const ABORT: Self = Self(26);
    /// The authentication token expired.
    pub const AUTHTOK_EXPIRED: Self = Self(27);
    /// PAM did not recognize the module.
    pub const MODULE_UNKNOWN: Self = Self(28);
    /// The requested PAM item was invalid.
    pub const BAD_ITEM: Self = Self(29);
    /// The conversation is waiting for data.
    pub const CONV_AGAIN: Self = Self(30);
    /// Resume the operation once the conversation completes.
    pub const INCOMPLETE: Self = Self(31);

    /// Returns the Linux-PAM integer code.
    pub const fn code(self) -> c_int {
        self.0
    }
}

impl TryFrom<c_int> for Status {
    type Error = Error;

    fn try_from(code: c_int) -> Result<Self, Error> {
        if (Self::SUCCESS.0..=Self::INCOMPLETE.0).contains(&code) {
            Ok(Self(code))
        } else {
            Err(Error::UnknownStatus(code))
        }
    }
}

/// A failure reported by PAM or detected while interpreting its output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// PAM reported a recognized failure code.
    Pam(Status),
    /// PAM returned an integer outside the known status range.
    UnknownStatus(c_int),
    /// PAM reported success but did not provide the required output.
    InvalidOutput,
}
