# Security policy

## Status and deployment boundary

Pamlume `0.1.0` is an unpublished Linux-PAM service module library qualified
only for isolated synthetic testing. **Do not install Pamlume or its fixtures
in a host login, unlock, sudo or polkit stack** until separate full-OS
cross-distro, isolated installation, hardware and rollback gates pass.

## Trust boundaries and caller obligations

Pamlume wraps selected Linux-PAM C entry points and items. It makes no
authentication, authorization, locality, lockout or fallback decisions.

- **Identity and locality:** `cached_user()`, `acquire_user()`, `service()`,
  `remote_host()`, `tty()` and `x_display()` return unverified PAM item data.
  A username lookup never grants access. Treat missing `PAM_RHOST` as unknown
  origin; never conflate `PAM_TTY` with `PAM_XDISPLAY`.
- **Secrets and tokens:** `with_cached_token()`, `acquire_token()`,
  `set_token()` and `clear_token()` are restricted to
  `Authentication::authenticate`. `AuthToken` borrows PAM-owned bytes without
  making library-owned copies or promising physical memory erasure. Callers
  must protect any copies they make and keep secrets, identifiers, untrusted
  text and line breaks out of `info()`, `error()`, `warning()`, panic payloads
  and PAM environment variables.
- **Unsafe transaction storage:** `Context::set_data()` and
  `Context::with_data()` are `unsafe`. Pamlume provides no global handle
  registry and no safe typed lookup by key name. Keep `PAM_SERVICE` fixed from
  handle creation through `pam_end` and never reload handlers. The sole
  final-dispatch exception requires external proof of every requirement in
  [README.md](README.md#final-dispatch-only).
- **Panic containment:** Dispatch catches ordinary Rust unwinds and maps them
  to `Status::SYSTEM_ERR` (`PAM_SYSTEM_ERR`). Module data cleanup catches
  ordinary unwinds without returning a status. Invalid pointers, foreign
  exceptions, aborting builds, allocation aborts and panics during active
  unwinding are outside recovery.

## Qualified and excluded environments

- Reference test target: Arch Linux x86-64 glibc (`2.44+r95+ga19add984c22-1`)
  and Linux-PAM `1.7.3-1` (plus `v1.7.0..v1.7.3` core lifetime/handler source
  verification and `v1.7.3..v1.7.4` `libpam/` and `libpam_internal/`
  header/source verification).
- Cross-distro runtime library qualification (warning and two-module PAM
  lifetime/residency suites in offline VMs, matched runtime libraries only):
  Fedora 44 (`pam 1.7.2-2.fc44`, `glibc 2.43-9.fc44.x86_64`), Debian testing
  (`libpam0g 1.7.0-8`, `libc6 2.43-7`) and Ubuntu 26.10
  (`libpam0g 1.7.0-5ubuntu4`, `libc6 2.44-1ubuntu2.1`).
- **Excluded / unqualified:** Linux-PAM versions below `1.7.0` among tested
  builds are unqualified—specifically Ubuntu 22.04 (`1.4.0-11ubuntu2.8`,
  missing upstream `50ab1eda`/`v1.5.0` and `4e8af902`/`v1.6.0` cleanup fixes)
  and Ubuntu 24.04 (`1.5.3-5ubuntu5.7`, includes `50ab1eda` but missing
  `4e8af902`). Musl libc, non-x86-64 architectures and full installed
  distributions are not qualified.

## Reporting a vulnerability

Report suspected vulnerabilities privately through the repository's security
advisory channel once published. Do not include real user credentials,
biometric templates, private keys or live host PAM logs in any report.
