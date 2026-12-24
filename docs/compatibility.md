# Proposed compatibility terms for the v0.2.0 preview

The API remains open for feedback. Compare the released
[v0.1.0](https://github.com/archledger/pamlume/tree/8982f74df8257ec09bfb69dad43fed0da1899627)
with the unreleased
[preview snapshot](https://github.com/archledger/pamlume/tree/c61a908a2d69adceeb275abcc4bc48938f0ad92e).
Both manifests say `0.1.0`. Use the [full GitHub pins](preview.md#verify-both-pins-online)
and retain each consumer's lockfile. Keep Rust 1.88.0 as the minimum
and zero Cargo dependencies, including build and test dependencies.

## What module authors can rely on at both pins

- The four [service traits and six callbacks](../README.md#writing-a-module)
  keep their signatures. `export_module!` emits the same Linux-PAM C
  symbols for the selected groups. The preview adds a compile-time check
  of each function type. Omitting a group differs from returning
  `Status::IGNORE`. Rebuild the module for each pin. Rust layout and
  hidden macro helpers are outside this contract.
- `bits()` retains the original flags and `unknown_bits()` preserves
  uninterpreted bits. Missing or conflicting selectors still skip the
  handler with `CRED_ERR` for credentials or `SERVICE_ERR` for password
  changes. Dispatch passes explicit statuses through unchanged. Unknown
  native status codes remain `Error::UnknownStatus`.
- The application owns the transaction. Context and argument borrows
  end with the callback. Silent user and token acquisition check only
  the cache. Pending input requires an explicit decision to resume.
  Pamlume never retries or grants access on a module's behalf.
  [Private data](ownership.md#private-transaction-data) still requires
  unsafe access and proof of residency through cleanup.

## What changes at the preview pin

`UserSource` and `DisplaySink` let [policy tests](testing.md) substitute
scripted username and display outcomes. `Context::prompt` and
`Context::converse` add single prompts and bounded text batches.
Check [reply ownership](ownership.md) before upgrading. Pamlume releases
the successful prompt string or the entire successful batch. Batch
display slots must be null even where `info` and `error` accept strings.

`Context::password` exposes [phase-specific reads](../README.md#password-changes)
only in the password callback. Existing authentication token methods stay
authentication-only. Readers borrow PAM-owned tokens. A cached replacement
does not prove confirmation or an account change.

The optional [client](client-consumer.md) is absent from v0.1.0 and off
by default in the preview. Assess it separately. Its unsafe start is
limited to the private synthetic `pamlume-probe` fixture in a disposable
offline Linux-PAM 1.7.3 guest.

## Proposed rules for changes

Follow [Cargo's compatibility guidance](https://doc.rust-lang.org/cargo/reference/semver.html).
Reserve breaking changes for a new pre-1.0 minor line and document the
migration. Preserve exhaustive matches on existing enums, including
`UserAcquisition`, `MessageOutcome` and `TokenAcquisition`. Keep the new
`Echo`, `Message`, `PromptOutcome`, `ConversationError` and `PasswordError`
exhaustive too. Adding a variant or retrofitting `#[non_exhaustive]` breaks
consumers. So do new required trait methods or stricter caller obligations.

Review even defaulted methods for ambiguity. New inherent methods can
shadow extensions and glob imports can collide. Use explicit imports and
qualified calls like `NamePrompt::prompt(ctx)` in the
[two-pin check](preview.md#optional-compatibility-check).

That check exercises representative Rust policies. [Runtime evidence](support.md)
applies only to the listed revisions and operations. Before any freeze,
compare the [public interfaces](releasing.md#compare-the-public-interface).
The [six acceptance gates](releasing.md#apply-the-six-gates) and separate
release approval remain open for a future candidate.
