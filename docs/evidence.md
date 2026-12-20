# Interface evidence

## 2026-12-20: Linux-PAM 1.7.3 status codes and callback flags

Which integer values can a module interpret, and which bits select an operation?

- [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
  assigns all codes from `PAM_SUCCESS` (0) through `PAM_INCOMPLETE` (31).
  `_PAM_RETURN_VALUES` (32) is a count. Pamlume preserves any unrecognized
  code in `Error::UnknownStatus` so it cannot turn into success.
- [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h)
  declares six callbacks with `int` flags and `int` results. Rust 1.88.0
  defines [`c_int`](https://github.com/rust-lang/rust/blob/1.88.0/library/core/src/ffi/primitives.rs)
  as `i32` on x86-64 Linux. Tests include the sign bit to detect truncation.
- The [authentication](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_authenticate.3.xml)
  and [account](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_acct_mgmt.3.xml)
  manuals both allow `PAM_DISALLOW_NULL_AUTHTOK` (`0x0001`) and `PAM_SILENT`
  (`0x8000`). The [open](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_open_session.3.xml)
  and [close](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_close_session.3.xml)
  session manuals specify zero or `PAM_SILENT`.
- [`pam_sm_setcred`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_setcred.3.xml)
  lists establish, delete, reinitialize and refresh (`0x0002`, `0x0004`,
  `0x0008`, `0x0010` in `_pam_types.h`), with optional silence.
- [`pam_sm_chauthtok`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_chauthtok.3.xml)
  describes mutually exclusive preliminary and update phases (`0x4000` and
  `0x2000` in `pam_modules.h`). Silence and expired-only (`0x0020`) are
  independent modifiers. The [rendered manual](https://man7.org/linux/man-pages/man3/pam_sm_chauthtok.3.html)
  agrees but identifies a later revision, `1.7.4.0.1.g5179235c`; the tagged
  sources above determine the baseline.

Pamlume requires exactly one credential operation or password phase to avoid
guessing the caller's intent. Returning `PAM_CRED_ERR` (17) or `PAM_SERVICE_ERR`
(3), respectively, for missing or conflicting selectors is a Pamlume policy.
The conversion preserves unknown bits without giving them any role in selection.
These checks cover integer values only. They establish no native stack behavior
or production failure policy.

## 2026-12-20: License text

`COPYING` matches the [SPDX license list v3.27.0 GPL-3.0-or-later text](https://github.com/spdx/license-list-data/blob/v3.27.0/text/GPL-3.0-or-later.txt)
verbatim (SHA-256 `fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0`).
The source notices grant the option to use later versions.
