# Module API freeze for v0.2.0

The [merged preview](https://github.com/archledger/pamlume/tree/30f02836928d124c5348384e403ecc4ad18cded0)
defines the frozen Rust source API for v0.2.0. It covers the documented
public items and implementations with default features, including the
`export_module!` invocation syntax. Keep Rust 1.88.0 as the minimum and
zero Cargo dependencies, including build and test dependencies.

Any change to the frozen API
requires explicit review and a fresh
[interface comparison](releasing.md#compare-the-public-interface).

[v0.1.0](https://github.com/archledger/pamlume/tree/8982f74df8257ec09bfb69dad43fed0da1899627)
remains the stable release and rollback point. The
[earlier preview](https://github.com/archledger/pamlume/tree/c61a908a2d69adceeb275abcc4bc48938f0ad92e)
and merged preview have identical `src/` trees. All three manifests say
`0.1.0`. The first candidate used `0.2.0-rc.1`. The second became the
[v0.2.0 developer preview](https://github.com/archledger/pamlume/releases/tag/v0.2.0)
for synthetic tests only. Verify each
[exact GitHub pin](releasing.md#freeze-the-inputs) independently.

## Source comparison for the v0.3.0 proposal

This checkout uses `0.3.0` (unreleased). The preview and the development
snapshot `2191bb2` below both use `0.2.0`. Identify the source by commit
before choosing imports or enabling features.

| Revision | Module API and test support |
| --- | --- |
| v0.1.0 `8982f74df8257ec09bfb69dad43fed0da1899627` | Stable baseline. No `client` or `test-support` feature. |
| v0.2.0 `980f2d0354d0a08b9a28063fa705fd0a08d98067` | Synthetic-only preview. Adds policy traits, prompts, batches and password readers. Copy the scripted fixture for tests. |
| Development `2191bb2bfb9d6ce9ec5da8af9fcd6ef308ec76ff` | Adds `requesting_user`, module error traits and diagnostic levels by default. `test-support` is opt-in. |

Both tags specify `GPL-3.0-or-later`. The development revision specifies
`MIT OR Apache-2.0`. All three keep `publish = false`. Use the proposed
changes for synthetic tests only. Release qualification remains paused.

## What carries over from v0.1.0

- The four [service traits and six callbacks](../README.md#writing-a-module)
  keep their signatures. `export_module!` emits the same Linux-PAM C
  symbols for the selected groups. The v0.2.0 macro adds a compile-time
  check of each function type. Omitting a group differs from returning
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

## Additions since v0.1.0

The following additions first shipped in the v0.2.0 developer preview.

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

The experimental [client](client-consumer.md) is outside the freeze.
It is absent from v0.1.0 and disabled by default. Review it separately.
Its unsafe start is limited to the private synthetic `pamlume-probe`
fixture in a disposable offline Linux-PAM 1.7.3 guest. Development keeps
that boundary. Enabling both `client` and `test-support` adds the synthetic
`pamlume::client::assert_auth_reply` helper.

## Scripted tests on development pins

On the reviewed development pin, enable `test-support` for tests and replace
local fixture imports with `pamlume::test_support::{Script, Step, Expectation, assert_messages}`
as needed. The fixture adds no Cargo dependencies and works with Rust 1.88.
It is outside the frozen default module API and independent of `client`.
For the v0.2.0 preview, copy the fixture from the pinned source.
`Script::new` ignores display text. For [exact text checks](testing.md#check-exact-display-text),
both setups require a development pin containing `Script::new_with_display_text`.
[Set up either style of test](testing.md#script-ordered-interactions).

For [batch message comparisons](testing.md#batch-conversations), use a development
pin or copied fixture containing `assert_messages`. The scripted starter pin
`506550e` predates this helper.

To [check selected messages](testing.md#check-selected-messages), use a development
pin or copied fixture containing `Expectation` and `Script::from_expectations`.
The scripted starter pins `506550e` and pairs each expected notice text
with its result. The generator at `506550e` still pins `b054716`, which predates
`Expectation` and `Script::from_expectations`. Existing exhaustive matches on
`Step` still compile.

Development pins with `Script::run` support [automatic completion checks](testing.md#check-for-skipped-steps-on-early-returns).
Existing `finish()` calls still work. If an extension trait defines `run`,
the inherent method can shadow it when you update the dependency or the
copied fixture. Use a qualified call such as `MyTrait::run(script)` to
keep calling your extension.

To [check one operation per policy call](testing.md#check-one-operation-per-policy-call),
use a development pin or refresh your fixture from a commit containing
`Script::run_step`. The earlier scripted starter pin `b054716` includes this helper.
The generator at `b054716` still pins `7cf69e0`, which lacks
it. Changing the pin in an existing project leaves its tests unchanged.
If the helper shadows an extension method, use a qualified call such as
`MyTrait::run_step(&mut script, policy)`.

For [numbered diagnostics](testing.md#locate-a-failed-step), update the
development pin or copied fixture to a commit containing `Script::with_step_numbers`.
This method can also shadow an extension trait method of the same name.
Use `MyTrait::with_step_numbers(script)` to call the trait method.

## Requesting user in development

[Pin the exact development commit](choosing-a-revision.md#pin-a-development-commit)
for `Context::requesting_user()`. It copies the unverified `PAM_RUSER`
without prompting. Keep using `cached_user()` for the target account.

If an extension trait already defines `requesting_user`, review calls to
`ctx.requesting_user()` before updating. Rust considers receiver types in
order. For each matching receiver, inherent methods take precedence over
trait methods. A call that switches to
the inherent method may fail to compile. Even if the return types match,
it can silently change behavior. To keep calling your extension on
`&mut Context<'_>`, use the trait name, as in `MyTrait::requesting_user(ctx)`.

## Username results in development

`UserAcquisition` now carries `#[must_use]`. A statement such as
`ctx.acquire_user(None)?;` propagates errors but discards the successful
outcome, including `Pending`. This now warns and can break builds that
deny warnings. Match `Name`, `Silent` and `Pending` explicitly; see
[acquiring a username](../README.md#acquiring-a-username). In a test
that intentionally discards the outcome, write `let _ = ctx.acquire_user(None)?;`.
The variants, callback signatures and runtime behavior are unchanged.

## Diagnostic levels in development

The [module diagnostics API](module-diagnostics.md) adds
`Context::log_diagnostic` and `pamlume::DiagnosticLevel` after v0.2.0.
Choose `Error`, `Warning` or `Info`. Existing `Context::warning` calls
still submit at `Warning`. If you have a `log_diagnostic` extension,
check method resolution before updating.
Use `MyTrait::log_diagnostic(ctx, level, message)` to select the extension
explicitly. Import `DiagnosticLevel` by name to avoid glob conflicts.

`DiagnosticLevel` is `#[non_exhaustive]` from its introduction. Include a
wildcard arm when matching it outside Pamlume. The exhaustive enums
below retain their existing contracts.

## Compatibility across pre-1.0 releases

Follow [Cargo's compatibility guidance](https://doc.rust-lang.org/cargo/reference/semver.html).
Reserve breaking changes for a new pre-1.0 minor line and document the
migration. Preserve exhaustive matches on existing enums, including
`UserAcquisition`, `MessageOutcome` and `TokenAcquisition`. Keep the new
`Echo`, `Message`, `PromptOutcome`, `ConversationError` and `PasswordError`
exhaustive too. Adding a variant or retrofitting `#[non_exhaustive]` breaks
consumers. So do new required trait methods or stricter caller obligations.

The [downstream fixture](../tests/consumers/exhaustive.rs) matches every
variant explicitly. Compiling it in a separate crate catches a new
`#[non_exhaustive]` attribute that a match inside Pamlume would accept.
The match arms use `_` for payloads. The fixture checks their types by
assigning each tuple variant's constructor to a typed function pointer.
The `Reply` and `Available` constructors accept a generic `T`. Each
`Message` constructor accepts `&'a CStr` and returns `Message<'a>`.

From the checkout root, run the [enum test](../tests/test_registration.py)
offline with an installed Rust toolchain. It checks consumer editions
2021 and 2024 and emits only compiler metadata.

```sh
(cd tests && python3 -B -m unittest test_registration.RegistrationTests.test_exhaustive_module_enums)
```

If the compiler reports a missing variant, compare the enum with the
frozen API. For a constructor type mismatch, compare the variant's field
type and lifetime with the frozen definition and the fixture's signature.
Restore the frozen definition for an unintended API change.
If the fixture omitted an existing variant, add its explicit match arm.

Review even defaulted methods for ambiguity. If two glob imports introduce
the same name, using it can become ambiguous. For example, with both features
enabled, `client::*` and `test_support::*` both supply `Step`. Import
`pamlume::test_support::Step as ScriptStep` and `pamlume::client::Step as ClientStep`
explicitly. Check qualified calls like `NamePrompt::prompt(ctx)` in the
[two-pin check](preview.md#optional-compatibility-check).

That check exercises representative Rust policies.
[Ordinary CI](../.github/workflows/ci.yml) runs the registration and
[grouped export tests](../tests/test_group_exports.py) on Rust 1.88.0 and
stable. Coverage includes 2021 and 2024 consumers, exhaustive matches,
renamed imports, invalid registrations and selected group symbols.
Wait until the owner nominates an exact reviewed revision before running
the guest harness's full negative consumer tests and following the
[release procedure for comparing candidates](releasing.md#compare-the-public-interface).

Verify the native ABI and runtime behavior separately.
[Runtime evidence](support.md) applies
only to the listed revisions and operations. A stable release requires the
[comparison of consecutive candidates](releasing.md#compare-the-public-interface),
[six acceptance gates](releasing.md#apply-the-six-gates) and separate
release approval.

## Module error traits on development pins

Development revisions with standard error support implement `Display` and
`std::error::Error` for `Error`, `EnvError`, `TokenError`, `PasswordError`
and `ConversationError`. These implementations postdate the v0.2.0 preview.
Existing exhaustive matches still compile. Helpers returning
`Result<T, Box<dyn std::error::Error + Send + Sync>>` can now propagate
any of the five errors with `?`.

In Rust editions 2021 and 2024, an extension trait's `to_string()` can
conflict with the standard method. The same applies to `source()` when
`std::error::Error` is in scope. If the compiler reports `E0034`, qualify
the intended call. For example, `MyExtension::source(&err)` selects your
extension on either pin.
