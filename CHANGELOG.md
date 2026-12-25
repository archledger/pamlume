# Changelog

## [0.2.0-rc.1] - Unreleased

- Froze the [default module API](docs/compatibility.md) at the merged
  preview for v0.2.0. This candidate is untagged. Use v0.1.0 for rollback.
- Added a [revision guide](docs/choosing-a-revision.md) with an offline
  two-prompt test for the candidate.
- Added an [offline preview and rollback exercise](docs/preview.md) and
  synthetic compatibility, prompt and password tests.
- Added [release checks and rollback](docs/releasing.md) for exact Git
  revisions, including a receipt verifier and an offline library rehearsal.
- Added `UserSource`, `DisplaySink`, single and batched
  [conversations](docs/ownership.md) and
  [phase-specific password access](README.md#password-changes).
- Added the experimental [`client` feature](docs/client-consumer.md) for
  synthetic Linux-PAM 1.7.3 transactions. It requires an unsafe start in
  a private guest and reports the first failure and each cleanup outcome.
  Default features and module exports are unchanged.

## [0.1.0] - 2026-12-21

- Prepared `0.1.0` for GitHub-only exact-commit distribution
  (`https://github.com/archledger/pamlume`, `publish = false`), adding
  repository metadata, `deny.toml`, SHA-pinned GitHub Actions CI, CodeQL and
  workflow-audit checks, and recording full-OS KVM (Arch Linux and Fedora 44)
  and controlled hardware acceptance records in [docs/evidence.md](docs/evidence.md).
- Added checked conversions for Linux-PAM status codes and callback flags.
  Missing or conflicting credential operations and password phases return
  distinct errors. Unknown flag bits remain available to callers.
- Added four complete service traits and `export_module!` for selecting
  Linux-PAM callbacks. Handlers can read counted arguments, service names
  and cached users without prompting. Dispatch contains ordinary Rust
  unwinds under the isolated test policy.
- Added compile checks, isolated direct calls and private Linux-PAM 1.7.3
  stack tests, including concurrent transactions, two password phases,
  stack controls, object identity and per-handle callback order.
- Added `Context::remote_host()`, `tty()` and `x_display()` for passive,
  byte-preserving snapshots. Missing and empty values remain distinct.
- Added `Context::acquire_user()` for explicit username requests. It honors
  `PAM_SILENT` and distinguishes an owned name, silent absence and pending
  input. `cached_user()` remains passive. Modules decide when to return
  `Status::INCOMPLETE`; Pamlume never retries a conversation.
- Added `Context::info()` and `Context::error()` for literal display-only
  messages. `MessageOutcome` distinguishes acceptance, suppression under
  `PAM_SILENT` and pending conversation. Acceptance does not guarantee display.
- Added `Context::env_var()`, `set_env()` and `remove_env()` for named PAM
  transaction variables. Reads preserve empty values and return owned bytes.
  `EnvError` distinguishes invalid names, local buffer limits and native failures.
- Added unsafe `Context::set_data()` and `with_data()` for private transaction
  data. Integrators must prove ownership, type, pointer provenance and code
  residency through cleanup. Reads use a scoped closure and distinguish a
  missing name from an invalid null result.
- Added `Context::with_cached_token()`, `acquire_token()`, `set_token()` and
  `clear_token()` for the current token during authentication. Readers borrow
  PAM-owned bytes. Silent acquisition checks only the cache. Other callbacks
  return `TokenError::WrongCallback` before native access.
- Added `Context::warning()` for literal, nonsensitive diagnostics
  at `LOG_WARNING`. It works under `PAM_SILENT` without a conversation and
  provides no delivery confirmation.
- Clarified the unsafe module data lifetime requirements. Fixed service
  remains the default. The [final-dispatch exception](README.md#final-dispatch-only)
  requires independent residency and limits previously registered data to
  inspection, discard and quiet cleanup after an assignment attempt. Handler
  reload is always excluded.
- Added crate packaging metadata (`description`, `readme`, explicit `include`
  allowlist and explicit `[lints]` table preventing workspace lint-inheritance
  warnings), [SECURITY.md](SECURITY.md) and [docs/provenance.md](docs/provenance.md)
  (including the Linux-PAM `v1.7.3..v1.7.4` `libpam/` and `libpam_internal/`
  interface check and advisory mapping), keeping `publish = false`.
- Documented cross-distro x86-64 glibc Linux-PAM `1.7.x` runtime lifetime
  scope (Arch `1.7.3-1`, Fedora 44 `1.7.2-2.fc44`, Debian testing `1.7.0-8`,
  Ubuntu 26.10 `1.7.0-5ubuntu4`), the `v1.7.0..v1.7.3` core check, and the
  verified exclusion of Ubuntu 22.04 (`1.4.0-11ubuntu2.8`) and Ubuntu 24.04
  (`1.5.3-5ubuntu5.7`).
