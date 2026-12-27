// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{Error, Status, UserAcquisition, UserSource};
use std::ffi::CStr;

pub(super) fn decide(
    source: &mut impl UserSource,
    prompt: Option<&CStr>,
    expected: &CStr,
) -> Status {
    match source.acquire_user(prompt) {
        Ok(UserAcquisition::Name(name)) if name.as_c_str() == expected => Status::PERM_DENIED,
        Ok(UserAcquisition::Silent) => Status::AUTHINFO_UNAVAIL,
        Ok(UserAcquisition::Pending) => Status::INCOMPLETE,
        Err(Error::Pam(status @ (Status::CONV_ERR | Status::ABORT))) => status,
        _ => Status::SERVICE_ERR,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MarkerState {
    pub transaction: i32,
    pub user: i32,
    pub used: bool,
}

// Select a replacement for the fixed-service probe. This never grants access.
pub(super) fn next_marker(
    transaction: i32,
    user: i32,
    bits: i32,
    prior: Option<MarkerState>,
    assignment: Option<Result<&CStr, Status>>,
) -> Option<MarkerState> {
    // An attempted service assignment is terminal, even if refused or
    // identical. The consumer must learn about attempts out of band.
    if assignment.is_some() || prior.is_some_and(|m| m.transaction != transaction) {
        return None;
    }
    let used = match (bits, prior) {
        (0, None) => false,
        (0x8000, Some(m)) if !m.used && m.user == user => true,
        (0x8001, Some(m)) if m.used && matches!((m.user, user), (1, 3) | (3, 1)) => false,
        _ => return None,
    };
    Some(MarkerState {
        transaction,
        user,
        used,
    })
}
