// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::Status;
use std::ffi::c_int;

const SILENT: c_int = 0x8000;
const DISALLOW_NULL_TOKEN: c_int = 0x0001;
const CREDENTIAL_MASK: c_int = 0x0002 | 0x0004 | 0x0008 | 0x0010;
const PHASE_MASK: c_int = 0x4000 | 0x2000;
const EXPIRED_ONLY: c_int = 0x0020;

pub(crate) const fn is_silent(bits: c_int) -> bool {
    bits & SILENT != 0
}

macro_rules! flag_accessors {
    ($known:expr) => {
        /// Returns the original flags, including any unknown bits.
        pub const fn bits(self) -> c_int {
            self.bits
        }

        /// Returns the bits that this callback does not interpret.
        pub const fn unknown_bits(self) -> c_int {
            self.bits & !(SILENT | $known)
        }

        /// Whether the caller requested that the module suppress messages.
        pub const fn silent(self) -> bool {
            is_silent(self.bits)
        }
    };
}

/// Flags for `pam_sm_authenticate`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthFlags {
    bits: c_int,
}

impl From<c_int> for AuthFlags {
    fn from(bits: c_int) -> Self {
        Self { bits }
    }
}

impl AuthFlags {
    flag_accessors!(DISALLOW_NULL_TOKEN);

    /// Whether a null authentication token must be rejected.
    pub const fn disallow_null_token(self) -> bool {
        self.bits & DISALLOW_NULL_TOKEN != 0
    }
}

/// Flags for `pam_sm_acct_mgmt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountFlags {
    bits: c_int,
}

impl From<c_int> for AccountFlags {
    fn from(bits: c_int) -> Self {
        Self { bits }
    }
}

impl AccountFlags {
    flag_accessors!(DISALLOW_NULL_TOKEN);

    /// Whether a null authentication token must be rejected.
    pub const fn disallow_null_token(self) -> bool {
        self.bits & DISALLOW_NULL_TOKEN != 0
    }
}

/// Flags for `pam_sm_open_session` and `pam_sm_close_session`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionFlags {
    bits: c_int,
}

impl From<c_int> for SessionFlags {
    fn from(bits: c_int) -> Self {
        Self { bits }
    }
}

impl SessionFlags {
    flag_accessors!(0);
}

/// The requested change to user credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialOperation {
    /// Create credentials.
    Establish,
    /// Remove credentials.
    Delete,
    /// Initialize credentials again.
    Reinitialize,
    /// Extend the lifetime of credentials.
    Refresh,
}

/// Flags for `pam_sm_setcred`.
///
/// Conversion returns [`Status::CRED_ERR`] unless exactly one operation is set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialFlags {
    bits: c_int,
    operation: CredentialOperation,
}

impl TryFrom<c_int> for CredentialFlags {
    type Error = Status;

    fn try_from(bits: c_int) -> Result<Self, Status> {
        let operation = match bits & CREDENTIAL_MASK {
            0x0002 => CredentialOperation::Establish,
            0x0004 => CredentialOperation::Delete,
            0x0008 => CredentialOperation::Reinitialize,
            0x0010 => CredentialOperation::Refresh,
            _ => return Err(Status::CRED_ERR),
        };
        Ok(Self { bits, operation })
    }
}

impl CredentialFlags {
    flag_accessors!(CREDENTIAL_MASK);

    /// Returns the single operation requested by the caller.
    pub const fn operation(self) -> CredentialOperation {
        self.operation
    }
}

/// The current phase of `pam_sm_chauthtok`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasswordPhase {
    /// Check readiness without changing the token.
    Preliminary,
    /// Perform the requested change.
    Update,
}

/// Flags for `pam_sm_chauthtok`.
///
/// Conversion returns [`Status::SERVICE_ERR`] unless exactly one phase is set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasswordFlags {
    bits: c_int,
    phase: PasswordPhase,
}

impl TryFrom<c_int> for PasswordFlags {
    type Error = Status;

    fn try_from(bits: c_int) -> Result<Self, Status> {
        let phase = match bits & PHASE_MASK {
            0x4000 => PasswordPhase::Preliminary,
            0x2000 => PasswordPhase::Update,
            _ => return Err(Status::SERVICE_ERR),
        };
        Ok(Self { bits, phase })
    }
}

impl PasswordFlags {
    flag_accessors!(PHASE_MASK | EXPIRED_ONLY);

    /// Returns the single phase requested by the caller.
    pub const fn phase(self) -> PasswordPhase {
        self.phase
    }

    /// Whether changes are restricted to expired authentication tokens.
    pub const fn expired_only(self) -> bool {
        self.bits & EXPIRED_ONLY != 0
    }
}
