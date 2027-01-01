# Start a Rust module

Choose a module starter for a standalone Linux-PAM `cdylib` or choose the
client starter for a standalone Rust binary. Use synthetic inputs only.
Never install or load these modules, change PAM policy or supply credentials.
The default module tests a rule based on session arguments. Use identity for
target and requester names, scripted for resumable username requests or
notices, and password for phase flags. The client tests a conversation.

For all five starters, use an unprivileged shell on Linux with Git,
Rust 1.88.0 or later, Cargo,
a C linker and the Linux-PAM development headers and library (`libpam.so`).
Start at the root of a
[clean, verified GitHub checkout](../docs/choosing-a-revision.md#pin-a-development-commit).

## Starter compatibility

Run the generator from the verified checkout above. Each generated project
fetches its own Pamlume library revision. Follow the mode link for instructions
or open the revision link to copy the full 40-character hash from its URL.
All five development pins share version `0.2.0` with the GPL-3.0-or-later
preview. The feature columns show the Pamlume features active in each build.

| Generator mode | Library revision | Library license | Normal build | Tests | Required capability |
| --- | --- | --- | --- | --- | --- |
| [Session (default)](#session-starter) | [e2957b9](https://github.com/archledger/pamlume/tree/e2957b9d746d04855aac106c14a64b1ea13499d8) | [MIT OR Apache-2.0](../README.md#license) | none | none | session arguments |
| [Account and session (`--identity`)](#account-and-session-starter) | [ac3050b](https://github.com/archledger/pamlume/tree/ac3050b7e1f3cfed506d99e37c9b50b4f9445063) | [MIT OR Apache-2.0](../README.md#license) | none | none | `requesting_user` |
| [Authentication (`--scripted`)](#scripted-authentication-starter) | [506550e](https://github.com/archledger/pamlume/tree/506550e75a38589a8e2a4fdefff53818f54e900e) | [MIT OR Apache-2.0](../README.md#license) | none | `test-support` | `Script::from_expectations` |
| [Password (`--password`)](#password-phase-starter) | [7815219](https://github.com/archledger/pamlume/tree/78152192c78c050b96e2e66783ba886fb034e2cb) | [MIT OR Apache-2.0](../README.md#license) | none | none | `PasswordFlags::phase` |
| [Client (`--client`)](#client-starter) | [f6af637](https://github.com/archledger/pamlume/tree/f6af637c413d9f0094b2f93bcae9a4c5481d11c4) | [MIT OR Apache-2.0](../README.md#license) | `client` | `client`, `test-support` | `client::assert_auth_reply` |

## Generator help

Older scripts can create a project named `--help` or `-h`. From the root of
your verified development checkout, check for the help usage line before
listing all five starters. If the check fails, the script won't run.

```sh
grep -Fq '(-h | --help)' starter/create.sh && sh starter/create.sh --help
```

Use `--help` or `-h` alone. Both print the same help without creating files.
Combining either with other arguments exits with status 2.

## Project destinations

Use a new destination for each project. The script refuses any existing
path. Each new directory includes the source, manifest, lockfile, both
license texts, a `.gitignore` file and a README for that starter. A failed
copy can leave a partial directory.
Fix the cause and retry with a fresh path in both `create.sh` and `cd`.
For a directory named after a flag, use `./--help`, `./-h`, `./--client`,
`./--identity`, `./--scripted` or `./--password` in any mode.

## Session starter

With the [Linux prerequisites above](#start-a-rust-module), pass just the
destination from the verified checkout.

```sh
(
    set -eu
    sh starter/create.sh ../pam-session
    cd ../pam-session
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails after project creation, skip `create.sh`. Run
`cd ../pam-session`, retry `cargo fetch --locked`, then run both
offline commands above.

The one-time fetch caches Pamlume from GitHub. Expect `3 passed`. The
tests call `decide` in `../pam-session/src/lib.rs` directly. Opening a
session returns `IGNORE` for no arguments, `SESSION_ERR` for `maintenance`
alone and `SERVICE_ERR` for any other list. Closing always returns `IGNORE`.
Change the rule and its tests together, then repeat the two offline
commands from `../pam-session`.

## Account and session starter

With the [Linux prerequisites above](#start-a-rust-module), run this from
the verified checkout. Pass `--identity` before the destination. The flag
alone prints usage and exits with status 2 without creating a project.

```sh
(
    set -eu
    sh starter/create.sh --identity ../pam-identity
    cd ../pam-identity
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails, run `cd ../pam-identity` from the checkout. Retry
`cargo fetch --locked`, then run the two offline commands above.

Expect `3 passed`. Your `../pam-identity/src/lib.rs` is a copy of the
[tested policy](../tests/identity_policy.rs). Edit your rules and their
tests there. The tests call the decision functions directly with synthetic
values. They never invoke a PAM callback.

Lookup errors take precedence in both rules. When both lookups succeed
and the target is present, the account rule compares target and requester
names as separate byte strings. A target of `suspended` or a requester with the bytes
`b"listed\xff"` yields `PERM_DENIED`. A target of `maintenance` blocks
session opening with `SESSION_ERR`. For an ordinary target, a missing
requester leaves both rules at `IGNORE`, deferring the decision.
Closing always returns `IGNORE`. Neither policy grants access.

## Scripted authentication starter

With the [Linux prerequisites above](#start-a-rust-module), run this from
a verified development checkout where both `rev` values in
`starter/scripted/Cargo.toml.in` start with `506550e`. The generator at
`506550e` still pins `b054716`, which supports `run_step` but predates
`from_expectations`. Previously generated projects keep their original files.
[Updating the Git pin](#update-the-git-pin) alone leaves the tests unchanged.
Never install or load the module.

```sh
(
    set -eu
    sh starter/create.sh --scripted ../pam-scripted
    cd ../pam-scripted
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails, run `cd ../pam-scripted` from the checkout. Retry
`cargo fetch --locked`, then run the two offline commands above.

Expect `7 passed`. The tests call the policy directly without starting a PAM
transaction. Only the test module imports `Expectation`, `Script` and `Step`.

### Replay a pending notice

From `../pam-scripted`, run this single test.

```sh
cargo test --lib --locked --offline -- --exact tests::pending_notice_waits_for_each_resume
```

Check for `tests::pending_notice_waits_for_each_resume ... ok` and `1 passed`.
A sole `notice` skips username lookup. The test passes it directly to the
policy as `&[c"notice"]`. Leave the generator and test commands unchanged.

Each invocation requests `info(c"Demo access is unavailable.")` once.
The first two requests return `Pending`, so the policy returns `INCOMPLETE`
each time. The test explicitly resumes with the same script, argument and
operation. The third request returns `Accepted`, which yields `AUTH_ERR`,
as would `Silent`. Even `Accepted` cannot confirm that anyone saw the notice.
In the call to `Script::from_expectations`, each `Expectation::Info` pairs
the exact notice bytes with the result for that invocation.

This test uses `.with_step_numbers()`. The first request is step 1.
Each retry after `Pending` counts as another step, even for the same notice.
The outer `script.run` checks for unused steps when the closure returns.
Each `script.run_step` checks that one policy invocation consumes exactly
one step. The pending username test uses the same checks.

Try these edits separately in the generated `src/lib.rs`. Line numbers below
refer to the generated file with just that edit.

1. Skip the last resume. In `pending_notice_waits_for_each_resume`, comment
   out only the last assertion,
   `assert_eq!(script.run_step(notify), Status::AUTH_ERR);`.
   Keep all three steps and expected messages. Rerun the focused test above.
   Expect `missing operation at step 3`. The panic points to `script.run`
   at `src/lib.rs:68`, where the script checks for unused steps after the
   closure returns. Look inside the closure for the skipped resume.
   Restore the assertion and rerun for `1 passed`.
2. Remove the final period from the notice passed to `source.info` in
   `authentication_status`. Leave the test expectations unchanged. Rerun
   the focused test and expect `unexpected operation at step 1`. The panic
   points to `source.info` at `src/lib.rs:14`. The first request already
   differs from the expected bytes. The diagnostic omits both strings.
   Restore the period and rerun for `1 passed`.
3. Simulate a premature retry. In `pending_notice_waits_for_each_resume`,
   replace only the `let notify` line with this closure. Keep all three
   assertions and expected messages unchanged.

   ```rust
   let notify = |script: &mut Script| {
       let _ = authentication_status(script, &[c"notice"]);
       authentication_status(script, &[c"notice"])
   };
   ```

   Rerun the focused test. Both requests match and return `Pending`, so
   the closure still returns `INCOMPLETE`. Expect
   `extra operation in run_step at step 2` at the first `script.run_step`
   (`src/lib.rs:73` after the edit). The second request should have waited
   for the next invocation. Restore the original line
   `let notify = |script: &mut Script| authentication_status(script, &[c"notice"]);`
   and rerun for `1 passed`.

Every other argument list, including no arguments, requests a username.
A pending lookup resumes with the same prompt. A name or silent cache miss
yields `AUTH_ERR`. Display and lookup errors, even a raw `INCOMPLETE` error,
yield `SERVICE_ERR`. The username test covers this error on the first
resume after `Pending`. Credential deletion returns `IGNORE`. Establish,
reinitialize and refresh return `CRED_UNAVAIL`. No path grants access.

## Password phase starter

With the [Linux prerequisites above](#start-a-rust-module), start at the
root of a verified checkout that supports `--password`. The library revision in the
[compatibility table](#starter-compatibility) predates that generator flag.

```sh
(
    set -eu
    sh starter/create.sh --password ../pam-password
    cd ../pam-password
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails, run `cd ../pam-password` from the checkout. Retry
`cargo fetch --locked`, then run the two offline commands above.

Expect `4 passed`. The tests use synthetic flags to exercise each phase
independently. They make no PAM calls and never read or change a token.
Never install or load the module.

- For `Preliminary`, `IGNORE` means only that the demo abstains.
- For `Update`, the demo returns `AUTHTOK_ERR` because it makes no change.
- Silent, expired-only and unknown bits survive parsing without changing
  either decision.
- With both phase bits or neither, `PasswordFlags::try_from` returns
  `Err(Status::SERVICE_ERR)` before the decision runs.

### Check the update decision

From the checkout, run `cd ../pam-password`. In `src/lib.rs`, change only
the `PasswordPhase::Update` arm of `decide` from `Status::AUTHTOK_ERR` to
`Status::IGNORE`. Leave the tests unchanged and run the update test.

```sh
cargo test --lib --locked --offline -- --exact tests::update_reports_no_change
```

Expect the equality assertion to fail because the test still expects
`AUTHTOK_ERR`. Restore the original arm and rerun the same command.
Look for `tests::update_reports_no_change ... ok` and `1 passed`.

## Client starter

Use the [offline walkthrough](../docs/client-consumer.md#try-a-conversation-offline)
to run one example in place. To edit and test your own `Conversation`
handler, generate a separate application with the
[Linux prerequisites above](#start-a-rust-module). Use a verified development
checkout with the updated client template. Check that both `rev` values in
`starter/client/Cargo.toml.in` match the client revision in the
[compatibility table](#starter-compatibility).
That library commit itself still generates a starter with an older pin,
even though it already imports `assert_auth_reply`.

The demo enables only the experimental `client` feature in `[dependencies]`.
Tests add `test-support` through `[dev-dependencies]`. Previously generated
projects keep their original files. If your tests already use
`assert_auth_reply`, you can update the library by setting both `rev` values
in `Cargo.toml` to the full client hash from the [compatibility table](#starter-compatibility). Run
`cargo update -p pamlume` from your project directory and review
`Cargo.lock` before using `--locked`.

Keep all inputs synthetic and fixed. Never read user input, use credentials
or log messages or answers. The demo calls `respond` directly and makes no
PAM calls. It cannot qualify a native transaction or change the
[private test requirements](../docs/client-design.md#ownership).

From the checkout root, use a new destination and fetch once from GitHub.

```sh
sh starter/create.sh --client ../pam-client && cd ../pam-client && cargo fetch --locked
```

If the fetch fails, retry `cargo fetch --locked` inside `../pam-client`.
From that directory, run the tests and demo offline.

```sh
cargo test --locked --offline
cargo run --quiet --locked --offline
```

Expect `17 passed`. The demo checks the decision and ordered answers for
one mixed batch and prints only `Synthetic conversation passed.` on success.

### Find a mismatched answer

In `src/main.rs`, change only the second expected answer in
`answers_only_prompts_in_order` from `b"den"` to `b"hut"`. Leave `Demo` and
`main` unchanged. Run `cargo test --locked --offline`. Expect
`unexpected answers (first mismatch at answer 2, message 4)`.

Both positions start at one. The prompts are messages 2 and 4 because the
batch also contains `Info` at position 1 and `Error` at position 3. Only
prompts take answers. Restore `b"den"` and rerun the tests for `17 passed`.

For invalid replies, `expected reply` identifies the test's expectation and
`handler reply` identifies what `respond` returned. The helper omits message
and answer bytes from its own diagnostics. Handler output and panics pass
through unchanged.

### Try a different handler

In tests, `assert_auth_reply` validates the batch and expected reply before
calling `respond` once. It validates the returned reply, then compares the
decision and exact answer bytes in order. To test malformed output, use a
valid expectation such as `Reply::Cancel` so the helper reaches the handler.

- Supply 1–32 messages. Each message text and each answer may contain
  0–511 bytes without NUL. Recheck these limits if you change the Git pin.
- For `Answers`, give one answer per `EchoOn` or `EchoOff`, skipping `Info`
  and `Error`. Use `vec![vec![]]` for one empty answer and `vec![]` for
  a display-only batch.
- In this synthetic authentication example, `Pending` requires a prompt.
  The helper never waits, resumes or checks replay. `Cancel` stops the
  whole batch.

`Demo` matches styles and raw bytes, distinguishing `b"Map\xff"` from
`b"Map\xfe"`. Changing the last prompt cancels the mixed batch.

To try a handler that cancels the same mixed batch that `Demo` answers,
add this code inside `mod tests` after both imports in `src/main.rs`.

```rust
struct CancelAll;

impl Conversation for CancelAll {
    fn respond(&mut self, _: &[Message<'_>]) -> Reply {
        Reply::Cancel
    }
}

#[test]
fn cancels_mixed_batch() {
    assert_auth_reply(&mut CancelAll, &mixed_batch(), Reply::Cancel);
}
```

Rerun the tests. Look for `tests::cancels_mixed_batch ... ok` and
`18 passed`. To check your handler, pass it in place of `&mut CancelAll`
and set the expected reply independently.

## Check starter features (optional)

Use Python 3.10 or later and copy this version of the checker from a clean,
verified development checkout to a fresh sibling directory. Older versions
require files from the checkout. Keep the [license texts](../README.md#license)
with any copy you redistribute.

```sh
mkdir ../pam-feature-tools &&
  cp tests/check_starter_features.py ../pam-feature-tools/ &&
  cmp tests/check_starter_features.py ../pam-feature-tools/check_starter_features.py
```

Continue when `cmp` succeeds. The checker builds code and runs tests, so use
a trusted synthetic project with its pin already fetched by `cargo fetch --locked`.
Cargo's offline flags provide neither a sandbox nor verification of the chosen
pin. From the checkout root, check the session starter with this command.

```sh
(cd ../pam-session && python3 -I -B ../pam-feature-tools/check_starter_features.py session)
```

Use the directory and mode for your starter (`session`, `identity`,
`scripted`, `password`, or `client`). Module builds enable no pamlume
features. Client builds enable `client`. Only scripted and client tests add
`test-support`. A successful check reports the expected features for the
initial build, test, and rebuild. On failure, read the diagnostic for the
failed phase. For unexpected features, check the selected mode and the
dependency feature lists in the generated project's `Cargo.toml`.

For unmodified module starters, add `--shipped` to require zero ignored
tests and the same pass counts as CI: 3 for session, 3 for identity,
7 for scripted and 4 for password. Omit it after changing the test suite.

If you run the checker in a scripted project with `session`, it reports
`test: expected pamlume features (none), found test-support`. The scripted
tests use `test-support`. Retry from that project with the matching mode.

```sh
python3 -I -B ../pam-feature-tools/check_starter_features.py scripted
```

## Inspect the exports (optional)

These checks apply only to the four module starters. After a successful
module build, use Python 3.10 or later and GNU
`readelf` at `/usr/bin/readelf`. From the verified development checkout,
[copy and verify the standalone checker](../README.md#checking-module-exports)
in a fresh `../pam-tools` directory. With Cargo's default target directory, run the
command for your starter from the checkout root.

```sh
(cd ../pam-session && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_session_demo.so Session)
```

The session starter should export only `pam_sm_open_session` and
`pam_sm_close_session`.

```sh
(cd ../pam-identity && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_identity_demo.so Account Session)
```

The identity build exports the same two session callbacks plus
`pam_sm_acct_mgmt`.

```sh
(cd ../pam-scripted && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_scripted_demo.so Authentication)
```

The scripted build exports `pam_sm_authenticate` and `pam_sm_setcred`.

```sh
(cd ../pam-password && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_password_demo.so Password)
```

The password build should export only `pam_sm_chauthtok`.
The checker reads the symbol table without loading the module. From the
checkout root, you can also run `tests/check_exports.py` directly with
Python and pass the generated module path and the same groups.

## Update the Git pin

Each project's only Cargo dependency is Pamlume. Pamlume itself has no Cargo
dependencies. Find the current templates' library revisions in the
[compatibility table](#starter-compatibility).

To switch commits,
[verify the new revision and license](../docs/choosing-a-revision.md#pin-a-development-commit).
In a copy of your project, replace `rev` in `Cargo.toml` with the full
commit. In scripted and client projects, update both the dependency and
dev-dependency to the same revision and keep `test-support` on the dev entry only.
Run `cargo fetch` online without `--locked` to update
`Cargo.lock`. Check that both `?rev=` and `#` record that commit. Repeat
the locked offline checks and keep the manifest and lockfile together.

### Compare all five starters (maintainers)

At scope freeze and after a library version change, verify the candidate
commit as above. From a trusted checkout on Linux with Python 3.11+, Rust
1.88, Linux-PAM development files and `readelf`, run:

```sh
python3 -B tests/compare_starter_pins.py "$reviewed_full_sha" "$library_version"
```

If `/tmp` disallows execution, set `TMPDIR` to a trusted directory that
allows it. Keep Cargo configuration out of that directory and its ancestors.

Use the full lowercase SHA from `https://github.com/archledger/pamlume` and
its package version (for example, `0.2.0`). This manual check fetches online
into a fresh Cargo home, verifies both sets of pins before building, then
checks features, tests, module exports, synthetic client output and walkthroughs
offline. It restores the temporary copies and compares manifests and locks
byte for byte before cleanup. Resolve any mismatch before nomination.
