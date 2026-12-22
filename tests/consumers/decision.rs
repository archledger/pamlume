// SPDX-License-Identifier: GPL-3.0-or-later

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
