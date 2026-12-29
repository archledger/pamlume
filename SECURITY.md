# Security policy

## Status and deployment boundary

Pamlume is a Linux-PAM service module library distributed via GitHub
(<https://github.com/archledger/pamlume>) for exact-commit consumption. Keep
the trust boundaries and exact pin in every integration. The v0.2.0 developer
preview and development builds are for synthetic tests only. Never install
them, edit live PAM policy or rely on them for login or unlock.

Pamlume v0.1.0 has runtime evidence for four x86-64 glibc builds.
Installation and hardware trials with Irlume cover only the Arch and
Fedora families. See the [support table](docs/support.md#v010) for
exact versions and exclusions.

Follow the [release and recovery procedure](docs/releasing.md) before
changing a pin. Verify signatures and reviewer approvals independently.
A matching receipt alone establishes neither origin nor deployment safety.

[Development guest profiles](tests/native/profiles/) are for isolated
module testing. Keep pre-release and historical package sets offline.
A passing guest test applies only to the tested source, package set
and operations. It gives no deployment approval or assurance of vendor
security support. Recheck vendor advisories and retest changed builds
before relying on them. Emulation cannot establish native performance
or physical-device behavior.

## Experimental client

Only the [private Arch guest fixture](docs/client-consumer.md) is in scope.
The `client` feature is off by default. Calling `Transaction::start` is
unsafe even with the exact service name. The caller must verify isolation,
policy, runtime files and the [native contract](docs/client-design.md#ownership).
Require synchronous callbacks with valid storage, resident code through
process exit and a fresh single-threaded worker per attempt. Exit after
the attempt, immediately on a live-handle `PAM_ABORT` after end.
Use synthetic data only. Never log messages, identifiers or replies.
No host policies, real credentials, grants, logins or deployments are approved.

## Trust boundaries and caller obligations

Pamlume wraps selected Linux-PAM C entry points and items. It makes no
authentication, authorization, locality, lockout or fallback decisions.

- **Identity and locality:** `cached_user()`, `acquire_user()`, `service()`,
  `requesting_user()`, `remote_host()`, `tty()` and `x_display()` return
  unverified PAM item data. A username lookup never grants access. Keep the
  target account (`PAM_USER`) separate from the requester (`PAM_RUSER`).
  Treat a missing requester or origin host (`PAM_RHOST`) as unknown.
  Never conflate `PAM_TTY` with `PAM_XDISPLAY`.
- **Secrets and tokens:** `with_cached_token()`, `acquire_token()`,
  `set_token()` and `clear_token()` are restricted to
  `Authentication::authenticate`. `AuthToken` borrows PAM-owned bytes without
  making library-owned copies or promising physical memory erasure. Callers
  must protect any copies they make and keep secrets, identifiers, untrusted
  text and line breaks out of `info()`, `error()`, `warning()`,
  `log_diagnostic()`, panic payloads and PAM environment variables.
- **Password changes.** Only `Password::change_token` can borrow
  `PasswordAccess`. Read the previous value in either phase, acquire it
  only during preliminary checks, and access the proposed replacement
  only during update. Protect `OldPassword` and `NewPassword` like
  `AuthToken`, including copies. Never include either in prompts or
  diagnostics. A cached replacement can bypass confirmation. Verify
  identity and authorization independently, enforce password policy,
  respect `expired_only()` and never update an account during preliminary
  checks. Neither acquisition nor a cache hit proves an account changed.
  A helper error can conceal cancellation or a pending conversation.
  Do not retry on that assumption.
- **Unsafe transaction storage:** `Context::set_data()` and
  `Context::with_data()` are `unsafe`. Pamlume provides no global handle
  registry and no safe typed lookup by key name. Keep `PAM_SERVICE` fixed from
  handle creation through `pam_end` and never reload handlers. The sole
  final-dispatch exception requires external proof of every requirement in
  [README.md](README.md#final-dispatch-only), including ELF `DF_1_NODELETE`.
- **Panic containment:** Dispatch catches ordinary Rust unwinds and maps them
  to `Status::SYSTEM_ERR` (`PAM_SYSTEM_ERR`). Module data cleanup catches
  ordinary unwinds without returning a status. Invalid pointers, foreign
  exceptions, aborting builds, allocation aborts and panics during active
  unwinding are outside recovery.

## Qualified and excluded environments

Apply the [v0.1.0 limits](docs/support.md#v010) separately for runtime
libraries, package installation and physical devices. Review the
[native evidence](docs/evidence.md) and [advisory mapping](docs/provenance.md)
for the packages and module behavior you rely on.

On [Alpine 3.25](docs/evidence.md#alpine-325-x86-64), closing a module
handle does not clear its static storage. Keep transaction data on the
original handle and its service fixed through cleanup. The glibc
final-dispatch exception excludes musl. The isolated test image omits
vendor modules, including `pam_wheel` and `pam_setquota`. Review those
modules separately before considering any system stack.

The [Ubuntu LTS review](docs/evidence.md#ubuntu-lts-package-review)
keeps the listed 22.04 and 24.04 builds excluded for incomplete
cleanup. Check the [vendor dispositions](docs/evidence.md#ubuntu-advisory-scope)
and actual module configuration, including Noble's optional `nodns`
setting. Pamlume's empty Cargo dependency graph gives no assurance
about system libraries or vendor modules.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub Private Vulnerability
Reporting on <https://github.com/archledger/pamlume/security/advisories/new>.
Do not include real user credentials, biometric templates, private keys or
live host PAM logs in any report.
