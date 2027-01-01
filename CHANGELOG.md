# Changelog

## [Unreleased]

- Warn when a caller discards a `UserAcquisition` outcome. Review
  [username handling](docs/compatibility.md#username-results-in-development)
  before upgrading a project that denies warnings.
- Set the Pamlume package version to `0.3.0`. All five
  [starter projects](starter/README.md#starter-compatibility) keep their own
  version `0.1.0` and their existing Pamlume `0.2.0` pins.
- Add [`DiagnosticLevel` and `Context::log_diagnostic`](docs/module-diagnostics.md)
  for error, warning and informational messages through `pam_syslog`.
  `Context::warning` keeps its signature and behavior.
- Compare synthetic module messages in order with
  [`test_support::assert_messages`](docs/testing.md#batch-conversations) from a development
  pin containing the helper. The scripted starter pin `506550e` predates it.
- [Replay a pending multi-prompt form](docs/testing.md#batch-conversations)
  offline and check the exact message order, text and resumed reply slots.
- [Replay a pending session-label prompt](docs/testing.md#test-prompt-and-password-decisions)
  and check its byte reader offline.
- Use `Script::from_expectations` to [check selected messages](docs/testing.md#check-selected-messages)
  and pair each expected text with its result. The scripted starter now pins
  `506550e` and uses these inline expectations for every notice.
- Use `Script::run_step` to [check one operation per policy call](docs/testing.md#check-one-operation-per-policy-call)
  and catch premature retries in synthetic tests.
- The scripted starter now checks each pending notice and username lookup
  with `Script::run_step`. The [walkthrough](starter/README.md#replay-a-pending-notice)
  shows how to spot a retry before the next invocation.
- [Script failures](docs/testing.md#locate-a-failed-step) now point to the
  direct call in your test or policy.
- The scripted starter's [pending notice test](starter/README.md#replay-a-pending-notice)
  now identifies the failed step and points to `script.run` for a skipped
  resume or `source.info` for a changed notice.
- Add `Script::with_step_numbers` to [locate a failed step](docs/testing.md#locate-a-failed-step)
  in synthetic tests.
- The [client starter](starter/README.md#find-a-mismatched-answer) shows
  how to trace a mismatched answer to its prompt.
- [`client::assert_auth_reply`](docs/client-consumer.md#check-a-handler-in-your-own-tests)
  identifies the first mismatched answer and its message, and says which reply is invalid.
- The [starter feature checker](starter/README.md#check-starter-features-optional)
  reports the expected and observed features or artifact count for the failed phase.

- Include a local README with offline test instructions in each
  [generated starter project](starter/README.md#project-destinations).
- [Check starter features](starter/README.md#check-starter-features-optional) from a
  generated project with a standalone copy of the checker.
- Add `client::assert_auth_reply` to [check synthetic conversation replies](docs/client-consumer.md#check-a-handler-in-your-own-tests)
  with the `client` and `test-support` features.
- Use `Script::run` in the scripted starter to
  [catch a skipped resume](starter/README.md#replay-a-pending-notice).
  The tests also cover a username lookup that returns an error on resume.
- Add `Script::run` to [catch skipped steps on early returns](docs/testing.md#check-for-skipped-steps-on-early-returns).
  Check for [extension methods named `run`](docs/compatibility.md#scripted-tests-on-development-pins)
  before updating.
- Add [starter generator help](starter/README.md#generator-help). Use
  `./--help` and `./-h` for directories named after the new flags.
- Add a [password phase starter](starter/README.md#password-phase-starter)
  with four offline tests and a static check of `pam_sm_chauthtok`. Use
  `./--password` for a destination literally named `--password`.
- Show how to [read both results](docs/client-consumer.md#read-both-results)
  when opening a synthetic session fails and cleanup follows.
- Add a [client starter](starter/README.md#client-starter) with 17 offline
  tests using `client::assert_auth_reply`. The synthetic demo enables only
  `client`. Use `./--client` for a destination literally named `--client`.
- Show how to [test a client conversation offline](docs/client-consumer.md#try-a-conversation-offline)
  with synthetic messages.
- Add `Script::new_with_display_text` for [exact display checks](docs/testing.md#check-exact-display-text)
  in synthetic tests. `Script::new` still ignores display text.
- Add a [scripted authentication starter](starter/README.md#scripted-authentication-starter)
  with seven synthetic tests and a static check of its authentication exports.
  The first copies ignored all arguments. A sole `notice` now requests a
  resumable informational message instead of a username.
- Add the opt-in `test-support` feature for importing `Script` and `Step`
  in [downstream policy tests](docs/testing.md#script-ordered-interactions).
- Make the [static export checker](README.md#checking-module-exports) usable as a
  single file in downstream projects, including the module starters.
- Add an opt-in [account and session starter](starter/README.md#account-and-session-starter)
  with three synthetic identity policy tests and a static check of its three PAM exports.
- Show how to [test account and session policies offline](docs/testing.md#test-cached-target-and-requester-values)
  using synthetic target and requester values.
- Implement `Display` and `std::error::Error` for the five module error
  types. See [how to inspect a cause](docs/troubleshooting.md#inspect-a-module-errors-cause).
- Offer Pamlume under MIT or Apache-2.0 at the user's choice.
  [Pin the development commit](docs/choosing-a-revision.md#pin-a-development-commit).
  Both published tags retain GPL-3.0-or-later.
- Add an [offline first example](README.md#try-a-module-without-installing-it)
  and check license metadata and files in source archives.
- Add a [Rust session module starter](starter/README.md) with a pinned
  GitHub dependency, offline policy tests and a static check of both exports.
- [Compare Rust PAM libraries](docs/comparison.md) for module authors
  and application developers, including what happens if you omit a session hook.
- Add a [module cookbook](docs/module-cookbook.md) with offline recipes
  for authentication, account restrictions, maintenance and session cleanup.
  Run the new authentication and account example tests in CI.
- Add a [guide index](docs/README.md) and show how to
  [verify a fresh checkout and run the first offline test](README.md#try-a-module-without-installing-it).
- Add `Context::requesting_user()` to read `PAM_RUSER` without prompting.
  Check for [extension methods with the same name](docs/compatibility.md#requesting-user-in-development)
  before updating your pin.

## [0.2.0](https://github.com/archledger/pamlume/releases/tag/v0.2.0) - 2026-12-27

Source-only developer preview for synthetic tests. v0.1.0 remains the
stable release and rollback point.

- Froze the [default module API](docs/compatibility.md). Default features,
  callback signatures and selected PAM exports carry over from v0.1.0.
  See the [upgrade guide](docs/migration.md#upgrade-and-roll-back) for
  method name conflicts and reply handling.
- Added single prompts, bounded [text conversations](docs/ownership.md)
  and [phase-specific password access](README.md#password-changes).
  `UserSource` and `DisplaySink` let [policy tests](docs/testing.md)
  script username and display outcomes.
- Added registration diagnostics and compile-time checks of export
  signatures. The [offline checker](README.md#checking-module-exports)
  lists, checks and compares hook names without loading the module.
- Added a [maintenance example](examples/maintenance.rs) combining
  `Account` and `Session` and a [migration walkthrough](docs/migration-walkthrough.md)
  that catches a changed result despite matching exports.
- Expanded tests for all 15 group selections, callback and reader borrows,
  exhaustive enum matches, mixed prompts and password decisions.
- Added the experimental [`client` feature](docs/client-consumer.md),
  disabled by default. Its unsafe start is limited to the synthetic
  `pamlume-probe` service in a disposable offline Linux-PAM 1.7.3 guest.
  It reports the first failure and each cleanup outcome.
- Added a [revision guide](docs/choosing-a-revision.md), a release receipt
  verifier and an [offline rollback rehearsal](docs/releasing.md#rehearse-the-library-rollback).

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
