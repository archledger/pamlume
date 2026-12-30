# Working on Pamlume

Pamlume is a Rust library for writing Linux-PAM service modules. The
consumer decides who gets access, when to fall back and how to handle
lockouts. Keep those decisions in the consumer.

## Before you start

1. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
   Check the branch, full commit ID and working tree. Preserve unrelated
   changes. Start each independent change from verified `main`.
2. Use synthetic inputs. Never install a development build, change live
   PAM policy, load a module on the host or test through login or unlock.
   Skip native checks during ordinary contributions.
3. Keep real credentials, real PAM user identifiers, biometric data and
   live PAM logs out of fixtures, diagnostics, commits and reports. Follow the
   [private reporting procedure](SECURITY.md#reporting-a-vulnerability)
   for suspected vulnerabilities. Keep details out of public issues and PRs.

## Find the code and its tests

| Change | Start here | Check alongside it |
| --- | --- | --- |
| Module registration and C exports | [Traits and macro](src/module.rs), [dispatch](src/dispatch.rs) | [Registration diagnostics](tests/test_registration.py), [group exports](tests/test_group_exports.py) |
| Callback arguments and results | [Context](src/context.rs), [flags](src/flags.rs), [status codes](src/status.rs) | [Contract tests](tests/contract.rs), [compatibility tests](tests/compatibility.rs) |
| Prompts, tokens and transaction data | [Conversation](src/context/conversation.rs), [passwords](src/context/password.rs), [data](src/context/data.rs) | [Reply ownership](docs/ownership.md), [prompt and password tests](tests/prompt_password.rs) |
| Synthetic interactions | [Policy traits](src/interaction.rs), [scripted fixture](tests/support/script.rs) | [Interaction tests](tests/interaction.rs), [testing guide](docs/testing.md) |
| Experimental client | [Client API](src/client.rs), [client design](docs/client-design.md) | [Client tests](tests/client.rs), [consumer guide](docs/client-consumer.md) |
| Generated projects | [Starter guide](starter/README.md), [generator](starter/create.sh) | [Starter tests](tests/test_starter.py), [pin checks](tests/check_starter_pin.py) |

Check [src/lib.rs](src/lib.rs) before moving files. It exposes
`tests/support/script.rs` as `pamlume::test_support` under `test-support`
and includes `docs/testing.md` and `docs/support.md` in the crate docs.
Edits to those files can affect downstream builds and doctests.

## Preserve the public contract

- Keep Rust 2021 and the Rust 1.88.0 minimum. Test downstream consumers
  in editions 2021 and 2024. Check [Cargo.toml](Cargo.toml) and
  [Cargo.lock](Cargo.lock) together.
- Keep zero Cargo dependencies, including optional, target-specific,
  build and dev dependencies. Keep `publish = false` and GitHub-only
  distribution. Preserve the exact reviewed Git pins in consumer examples.
- Keep `MIT OR Apache-2.0` and both license texts. The
  [license history](docs/provenance.md#license-and-dependencies) explains
  which terms apply to earlier tags.
- Check the [module API freeze](docs/compatibility.md) before changing
  signatures, trait implementations, macro syntax or feature defaults.
  Changes to the frozen API require explicit review and a fresh
  [interface comparison](docs/releasing.md#compare-the-public-interface).
- Invoke `export_module!` once in a consumer `cdylib`. Export only the
  selected groups, with every callback in each group. Omitting a group
  and returning `Status::IGNORE` have different effects.

| Group | Required Rust methods | Linux-PAM symbols |
| --- | --- | --- |
| `Authentication` | `authenticate`, `set_credentials` | `pam_sm_authenticate`, `pam_sm_setcred` |
| `Account` | `check_account` | `pam_sm_acct_mgmt` |
| `Session` | `open_session`, `close_session` | `pam_sm_open_session`, `pam_sm_close_session` |
| `Password` | `change_token` | `pam_sm_chauthtok` |

For registration changes, check all 15 nonempty group selections and the
negative fixtures. Use the [export checker](README.md#checking-module-exports)
to inspect the built objects without loading them. Verify the expected
symbols and diagnostics: an inspection error can also produce exit code 1.

## Review callback changes

- Calls may repeat or arrive in a different order. Preserve the handler's
  status without automatic retries. Distinguish silent requests, pending
  conversations, cancellation and failure in tests.
- Treat PAM items as unverified input. `PAM_USER` is the target account;
  `PAM_RUSER` is the requester. A missing requester or remote host is
  unknown. A successful lookup alone cannot establish identity.
- Borrow the live handle exclusively for each callback. Never re-enter
  it, use it concurrently or retain borrowed arguments after return.
  Document the caller obligations at each unsafe boundary. See the
  [native safety contract](README.md#native-safety-and-failure-limits).
- Check the handle and argument layout before decoding flags. A null
  handle or negative count returns `Status::SERVICE_ERR` without calling
  the handler. Invalid credential operations return `Status::CRED_ERR`.
  Preserve `Status::SYSTEM_ERR` for ordinary unwinds caught by dispatch.
  Data cleanup has no return status. Never let an unwind cross the C boundary.
- Restrict authentication token methods to `Authentication::authenticate`.
  Within `Password::change_token`, acquire the old password only during
  preliminary checks and access the replacement only during update.
  Never change an account during preliminary checks.
- PAM owns its tokens. Guard an owned prompt reply before calling a
  reader. For a successful direct conversation, guard the whole response
  array before examining any entry. Test cleanup when a later entry fails.
  Keep secrets and untrusted text out of panic payloads and logs.
- `Context::set_data` and `Context::with_data` are unsafe even for a lookup
  expected to miss. Prove pointer provenance, type, exclusive control and
  code residency through cleanup. Keep the service fixed through `pam_end`.
  Never reload handlers. Review the narrow
  [final-dispatch exception](README.md#final-dispatch-only) separately.

## Choose checks for the change

Run checks from the repository root as an unprivileged user. Review the
[CI workflow](.github/workflows/ci.yml) for prerequisites and exact feature
combinations. Use a clean scratch directory for generated consumers.

**Documentation:** Render the changed Markdown and follow its links.
Check examples against the revision they target. For release procedures,
run the synthetic receipt and rollback fixtures:

```sh
python3 -B -m unittest discover -s tests -p 'test_release.py'
python3 -B -m unittest discover -s tests -p 'test_rollback.py'
```

**Rust changes:** For a fix, add a regression case that reproduces the defect.
For a new behavior, test both the intended result and a refusal or error.
Start with the affected test and confirm it ran. Then run the common
checks with Rust 1.88.0 and stable, selecting each toolchain in turn:

```sh
python3 -B tests/policy.py
cargo fmt --all -- --check
rustfmt --edition 2021 --check tests/consumers/*.rs
rustfmt --edition 2024 --check tests/consumers/*.rs
cargo clippy --all-targets --locked --offline -- -D warnings -D missing_docs
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --no-deps --locked --offline
cargo test --locked --offline
cargo test --release --locked --offline
```

For feature changes, also run the corresponding CI steps for `client`,
`test-support` and both together. Preserve the default build. Check that
`cargo package --list --locked --offline` includes `tests/support/script.rs`.
For starter changes, verify the generated manifest, lockfile and feature
selection in a fresh project.

**Native qualification:** Avoid unrestricted Python test discovery.
`tests/test_runner.py` needs a pinned guest. Reserve it and the `direct`,
`stack` and `all` modes of `tests/run.py` for authorized checks in a
disposable offline VM. Follow the [guest procedure](docs/qualification.md).
Stop if isolation, tools or runtime files cannot be verified. Never run
the native driver or load a fixture directly.

**Experimental client:** Keep `client` off by default. Use
[scripted interactions](docs/client-consumer.md#try-a-conversation-offline)
for ordinary tests. `Transaction::start` is unsafe. Native client checks
require the private synthetic Linux-PAM 1.7.3 service in the pinned Arch
guest. Verify isolation before calling PAM. Use one fresh single-threaded
worker per attempt and follow the [cleanup rules](docs/client-consumer.md#one-attempt-per-worker).

## Submit and review

- Keep each PR focused. Update affected examples and guides alongside
  behavior changes. Report commands, results, skipped checks and reasons.
  Keep raw qualification logs outside Git. Never weaken a test to get a pass.
- Follow the [commit and PR instructions](CONTRIBUTING.md#send-a-pull-request).
  Sign commits cryptographically and include exactly one human
  `Signed-off-by` trailer per non-merge commit. Verify both before pushing.
- Check CI and review threads on the exact proposed commit. Resolve
  findings and retest affected paths. Obtain explicit maintainer approval
  before merging.

## Keep release decisions separate

Follow [release checks and rollback](docs/releasing.md). A merge does
not nominate a release. F5 requires an exact owner-nominated commit.
Changing the [Irlume reference](docs/releasing.md#choose-the-irlume-reference-for-f5)
requires independent approval and merge of a separate Pamlume PR.
Preserve prior failures, signed tags, receipts and the rollback pin.

Keep [support claims](docs/support.md) scoped to the tested packages
and operations. Record untested environments explicitly. Obtain separate
approval for installed trials, hardware tests, release signing, tagging,
publication and consumer rollout. Never retarget a published tag.
