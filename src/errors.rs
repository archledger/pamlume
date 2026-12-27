// SPDX-License-Identifier: MIT OR Apache-2.0

//! Module errors describe each operation and expose its stored cause separately.

use crate::{ConversationError, EnvError, Error, PasswordError, TokenError};
use std::{error::Error as StdError, fmt};

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pam(status) => write!(f, "PAM status {}", status.code()),
            Self::UnknownStatus(raw) => write!(f, "unrecognized PAM status {raw}"),
            Self::InvalidOutput => f.write_str("PAM did not provide required output"),
        }
    }
}

impl StdError for Error {}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "invalid PAM environment variable name",
            Self::Buffer => "PAM environment buffer size or allocation limit reached",
            Self::Native(_) => "PAM environment write failed",
        })
    }
}

impl StdError for EnvError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Native(error) => Some(error),
            Self::InvalidName | Self::Buffer => None,
        }
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongCallback => "authentication token operation unavailable in this callback",
            Self::Access(_) => "authentication token access failed",
        })
    }
}

impl StdError for TokenError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Access(error) => Some(error),
            Self::WrongCallback => None,
        }
    }
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongPhase => "password operation unavailable in this phase",
            Self::Access(_) => "password token access failed",
        })
    }
}

impl StdError for PasswordError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Access(error) => Some(error),
            Self::WrongPhase => None,
        }
    }
}

impl fmt::Display for ConversationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCount => "conversation message count or length outside limits",
            Self::InvalidResponse => "invalid conversation response",
            Self::Access(_) => "conversation access failed",
        })
    }
}

impl StdError for ConversationError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Access(error) => Some(error),
            Self::InvalidCount | Self::InvalidResponse => None,
        }
    }
}
