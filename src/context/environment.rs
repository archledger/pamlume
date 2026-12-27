// SPDX-License-Identifier: MIT OR Apache-2.0

use super::Context;
use crate::{native, Error, Status};
use std::ffi::{c_int, CStr, CString};

/// A failure accessing one variable in the PAM transaction environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvError {
    /// The name was empty or contained `=`.
    InvalidName,
    /// The input exceeded `c_int::MAX` bytes including NUL, or reservation failed.
    Buffer,
    /// Linux-PAM rejected a write or returned an unknown status.
    Native(Error),
}

impl Context<'_> {
    /// Copies a named PAM environment value, preserving empty and non-UTF-8 bytes.
    ///
    /// Treat the snapshot as untrusted. It survives replacement and removal.
    /// `Ok(None)` means `pam_getenv` returned null, which cannot distinguish a
    /// missing name from a failed lookup. There is no process environment fallback.
    ///
    /// # Errors
    /// Returns [`EnvError::InvalidName`] for an empty name or one containing `=`,
    /// or [`EnvError::Buffer`] if the name including NUL exceeds `c_int::MAX` bytes.
    pub fn env_var(&mut self, name: &CStr) -> Result<Option<CString>, EnvError> {
        input_size(name, None)?;
        // SAFETY: The handle is exclusive and the name stays live through the call.
        let value = unsafe { native::pam_getenv(self.handle.as_ptr(), name.as_ptr()) };
        if value.is_null() {
            return Ok(None);
        }
        // SAFETY: PAM owns the terminated string. No other handle access can
        // change or free its storage before the copy finishes.
        Ok(Some(unsafe { CStr::from_ptr(value) }.to_owned()))
    }

    /// Sets or replaces a PAM environment value. An empty value stays present.
    ///
    /// Use trusted names and ordinary, non-secret values. Later modules and
    /// child programs may receive the data. Linux-PAM copies the assignment.
    /// A failed replacement may lose the previous value.
    ///
    /// # Errors
    /// [`EnvError::InvalidName`] rejects empty names and names containing `=`.
    /// [`EnvError::Buffer`] covers assignments over `c_int::MAX` bytes including
    /// `=` and NUL, or failed buffer reservation. [`EnvError::Native`] preserves
    /// any nonzero `pam_putenv` result.
    ///
    /// # Examples
    /// This probe always denies access, including when the check succeeds.
    ///
    /// ```no_run
    /// use pamlume::{Context, Status};
    ///
    /// fn probe(ctx: &mut Context<'_>) -> Status {
    ///     let key = c"PAMLUME_EXAMPLE";
    ///     if ctx.set_env(key, c"").is_err() {
    ///         return Status::SERVICE_ERR;
    ///     }
    ///     let snapshot = ctx.env_var(key);
    ///     if ctx.remove_env(key).is_ok()
    ///         && matches!(snapshot, Ok(Some(value)) if value.as_c_str() == c"")
    ///     {
    ///         Status::PERM_DENIED
    ///     } else {
    ///         Status::SERVICE_ERR
    ///     }
    /// }
    /// ```
    pub fn set_env(&mut self, name: &CStr, value: &CStr) -> Result<(), EnvError> {
        let input = assignment(name, value)?;
        // SAFETY: The handle is exclusive. The buffer ends with the value's
        // NUL and stays readable until PAM finishes copying the assignment.
        let code = unsafe { native::pam_putenv(self.handle.as_ptr(), input.as_ptr().cast()) };
        write_result(code)
    }

    /// Removes a named PAM environment entry. Linux-PAM may log the name.
    ///
    /// # Errors
    /// [`EnvError::InvalidName`] and [`EnvError::Buffer`] apply as in
    /// [`Self::env_var`]. [`EnvError::Native`] preserves any nonzero `pam_putenv`
    /// result, including `Error::Pam(Status::BAD_ITEM)` when the name is absent.
    pub fn remove_env(&mut self, name: &CStr) -> Result<(), EnvError> {
        input_size(name, None)?;
        // SAFETY: The exclusive handle and bare, terminated name remain live.
        let code = unsafe { native::pam_putenv(self.handle.as_ptr(), name.as_ptr()) };
        write_result(code)
    }
}

fn input_size(name: &CStr, value: Option<&CStr>) -> Result<usize, EnvError> {
    let name = name.to_bytes();
    if name.is_empty() || name.contains(&b'=') {
        return Err(EnvError::InvalidName);
    }
    encoded_size(name.len(), value.map(|v| v.to_bytes().len()))
}

fn encoded_size(name_len: usize, value_len: Option<usize>) -> Result<usize, EnvError> {
    let size = match value_len {
        None => name_len.checked_add(1),
        Some(len) => name_len.checked_add(len).and_then(|n| n.checked_add(2)),
    };
    size.filter(|&n| n <= c_int::MAX as usize)
        .ok_or(EnvError::Buffer)
}

fn assignment(name: &CStr, value: &CStr) -> Result<Vec<u8>, EnvError> {
    let size = input_size(name, Some(value))?;
    let mut input = Vec::new();
    input
        .try_reserve_exact(size)
        .map_err(|_| EnvError::Buffer)?;
    input.extend_from_slice(name.to_bytes());
    input.push(b'=');
    input.extend_from_slice(value.to_bytes_with_nul());
    Ok(input)
}

fn write_result(code: c_int) -> Result<(), EnvError> {
    match Status::try_from(code).map_err(EnvError::Native)? {
        Status::SUCCESS => Ok(()),
        status => Err(EnvError::Native(Error::Pam(status))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_be_empty_or_contain_an_assignment() {
        for name in [c"", c"=", c"=a", c"a=", c"a=b"] {
            assert_eq!(input_size(name, None), Err(EnvError::InvalidName));
            assert!(matches!(assignment(name, c""), Err(EnvError::InvalidName)));
        }
        assert_eq!(input_size(c" ", None), Ok(2));
        assert_eq!(input_size(c"\xff", None), Ok(2));
    }

    #[test]
    fn assignments_preserve_bytes_and_include_one_terminator() {
        for (name, value, expected) in [
            (c"a", c"", b"a=\0".as_slice()),
            (c"aa", c"=", b"aa==\0"),
            (c"a \xff", c"= b=\xfe ", b"a \xff== b=\xfe \0"),
        ] {
            assert_eq!(input_size(name, Some(value)), Ok(expected.len()));
            let bytes = assignment(name, value).unwrap();
            assert!(bytes == expected);
        }
    }

    #[test]
    fn size_limit_counts_separator_and_terminator_without_wrapping() {
        let max = c_int::MAX as usize;
        assert_eq!(encoded_size(max - 1, None), Ok(max));
        assert_eq!(encoded_size(max - 2, Some(0)), Ok(max));
        assert_eq!(encoded_size(1, Some(max - 3)), Ok(max));
        for (name, value) in [
            (max, None),
            (max - 1, Some(0)),
            (1, Some(max - 2)),
            (usize::MAX, None),
            (usize::MAX, Some(1)),
            (1, Some(usize::MAX)),
            (1, Some(usize::MAX - 2)),
        ] {
            assert_eq!(encoded_size(name, value), Err(EnvError::Buffer));
        }
    }

    #[test]
    fn only_native_success_completes_a_write() {
        assert_eq!(write_result(0), Ok(()));
        for (code, error) in [
            (5, Error::Pam(Status::BUF_ERR)),
            (29, Error::Pam(Status::BAD_ITEM)),
            (31, Error::Pam(Status::INCOMPLETE)),
            (-1, Error::UnknownStatus(-1)),
            (32, Error::UnknownStatus(32)),
        ] {
            assert_eq!(write_result(code), Err(EnvError::Native(error)));
        }
    }
}
