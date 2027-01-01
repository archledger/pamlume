# Tracing a private Linux-PAM transaction

**Experimental.** Enable `features = ["client"]` on an exact Git dependency
in the guest. The [synthetic worker](../tests/consumers/client.rs) also
requires the native observer linked by the runner below.
The feature is off by default. It adds `pamlume::client` without changing
the module API or adding Cargo dependencies. See the
[design and safety contract](client-design.md) before calling unsafe
`Transaction::start`. The service name alone cannot prove isolation.

## Try a conversation offline

To edit a handler and test it against several batches, generate the
[client starter](../starter/README.md#client-starter). For a quick check
in the checkout, run the example below.

The [`Conversation` example](../src/client.rs) calls `respond` directly.
It checks the order of two synthetic answers, requests a wait for a
separate prompt and cancels when a prompt changes. It makes no PAM calls.
A `Pending` reply alone does not establish a native wait or test resumption.

From the root of a verified development checkout containing the example,
with Rust 1.88 or later and the Linux-PAM link library available, run

```sh
cargo test --features client --locked --offline --doc client::Conversation
```

Look for `client::Conversation` marked `ok` and **1 passed**. A filter
that matches zero tests can also exit successfully. The worker isolation
requirements below apply before making any native calls.

### Check a handler in your own tests

[Pin a development commit](choosing-a-revision.md#pin-a-development-commit)
that includes `client::assert_auth_reply`. The `v0.2.0` tag predates this
helper. As in the [client starter](../starter/README.md#client-starter),
use the same verified full commit hash for both entries. Replace both
occurrences of `VERIFIED_FULL_SHA` in `Cargo.toml`.

```toml
[dependencies]
pamlume = { git = "https://github.com/archledger/pamlume", rev = "VERIFIED_FULL_SHA", features = ["client"] }

[dev-dependencies]
pamlume = { git = "https://github.com/archledger/pamlume", rev = "VERIFIED_FULL_SHA", features = ["test-support"] }
```

With Cargo resolver 2 or 3, integration tests get both features.
In the client starter, run `cargo build --locked --offline` after fetching
the pinned dependency. This builds the binary with only `client`. In a
workspace, other selected packages can also enable `test-support`.

Save this as `tests/reply.rs`. Once the lockfile and dependency cache are
ready, run `cargo test --locked --offline --test reply`.

```rust,test_harness
use pamlume::client::{assert_auth_reply, Conversation, Message, Reply, Style};

struct Picker;

impl Conversation for Picker {
    fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
        match messages {
            [Message {
                style: Style::EchoOn,
                text: b"Color",
            }] => Reply::Pending,
            _ => Reply::Cancel,
        }
    }
}

#[test]
fn wait_only_for_the_known_prompt() {
    let mut prompt = Message {
        style: Style::EchoOn,
        text: b"Color",
    };
    assert_auth_reply(&mut Picker, &[prompt], Reply::Pending);
    prompt.text = b"Size";
    assert_auth_reply(&mut Picker, &[prompt], Reply::Cancel);
}
```

Each assertion checks one synthetic batch and its reply. It makes no PAM
calls and cannot verify native waiting or resumption. The helper omits
message and answer bytes from its diagnostics. Handler panics propagate
unchanged, so use only synthetic data.

If the helper reports `unexpected answers (first mismatch at answer 2, message 4)`,
check the fourth message in the batch. Both positions start at one. In a batch
of `Info`, `EchoOn`, `Error`, `EchoOff`, only `EchoOn` and `EchoOff` take answers.
For an invalid reply, `expected reply` points to the test expectation and
`handler reply` points to the value returned by `respond`. Earlier development
pins may show shorter messages.

CI replays the [mismatched answer walkthrough](../starter/README.md#find-a-mismatched-answer)
in a temporary copy of the generated client and checks that all 17 tests pass
again after restoring the answer.

## One attempt per worker

1. In a disposable offline guest, give each unprivileged worker a fresh
   mount namespace. For Linux-PAM 1.7.3, expose only the read-only
   `pamlume-probe` policy in its private `/etc/pam.d`. Hide system and
   vendor policy, including `pam.conf` and
   [fallback service files](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c#L464-L530).
   Pin all four groups to the synthetic module with no includes.
   Verify isolation, policy bytes and runtime files before `pam_start`.
   Reject missing or substituted inputs and any other service before PAM.
2. The parent selects a case. The worker uses one thread, a synthetic
   identity and scripted input. The module records effects in counters
   only. No login, grant, account change or process credential change.
   After authentication require separate account approval. Establish
   credentials, open and immediately close the synthetic session, then
   finish. On failure stop forward progress and check what remains open.
3. Exit after the attempt, including abandonment. On `PAM_ABORT` with a
   live handle, go directly to end and exit, even during implicit cleanup.
   The parent checks the trace and worker exit independently of `Drop`,
   which cannot report a result. Never retry end or reuse the worker.

## Using the client

Implement `Conversation::respond(&mut self, messages: &[Message<'_>]) -> Reply`.
Each message has a `style` and borrowed `text: &[u8]`. Return
`Reply::Answers(Vec<Vec<u8>>)` in prompt order for `Style::EchoOff` and
`Style::EchoOn`. Omit `Info` and `Error`. Each answer may contain 0–511
bytes without NUL. Return `Reply::Cancel` to stop.

1. Call `authenticate()`. If `Reply::Pending` and a matching native wait
   yield `Authentication::Pending`, wait for input and call `resume(answers)`.
   An exact replay receives those answers once without another handler call.
2. On `Authentication::Complete`, call `check_account()`. For
   `Account::ChangeRequired`, cancel or call `change_expired_token()` and
   check again. Only `Account::Approved` allows `establish_credentials()`,
   then `open_session()` and optionally an explicit `close_session()`.
3. Consume the transaction with `finish()` even after a step error to
   inspect the [final cleanup report](client-design.md#what-finish-can-promise).
   On abort, end has already been attempted and the worker must exit.
   To abandon, `cancel()` consumes the transaction and reports cancellation
   or the earlier failure. Neither path prompts during teardown.

### Read both results

The [`ClientError` example](../src/client.rs) keeps the open error and the
result of `finish()`. In the two open failure cases below, check
`cleanup.delete` on the final error to distinguish successful deletion
from a separate `Step::Delete` failure. Both keep `Step::Open` as primary.

Replay both cases in one [Rust double test](../tests/client.rs) with the
offline prerequisites above. Expect **1 passed**.

```sh
cargo test --features client --locked --offline --test client session_error_releases_credentials -- --exact
```

## Expected traces

Read each row left to right. Start once successfully unless shown.
Use the [transition table's flags](client-design.md#state-transitions).
Start and end failures use a test double. Unmarked calls succeed.
Status names omit `PAM_`. The last column gives
the **argument** to [pam_end](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_end.3.xml),
which returns success unless marked. Pass the last application-level
native result. For example, successful deletion sets it to `PAM_SUCCESS`
even when open failed. Finish still reports the open failure. Cleanup
failure alone also makes finish fail.

| Case | Calls before teardown | Primary outcome | Cleanup before end | End argument |
| --- | --- | --- | --- | --- |
| Normal | auth, account, establish, open | Success | close, delete | SUCCESS |
| Start fails | start → BUF_ERR | Start error | None | No end |
| Authentication fails | auth → AUTH_ERR | Authentication error | None | AUTH_ERR |
| Account rejects | auth, account → PERM_DENIED | Account denial | None | PERM_DENIED |
| Change required | auth, account → NEW_AUTHTOK_REQD, change, account, establish, open | Success | explicit close, delete | SUCCESS |
| Resume | auth → INCOMPLETE, wait, auth, account, establish, open | Success | close, delete | SUCCESS |
| Cancel while pending | auth → INCOMPLETE, cancel | Cancelled | None | INCOMPLETE |
| Establish fails | auth, account, establish → CRED_ERR | Establish error | None | CRED_ERR |
| Open fails | auth, account, establish, open → SESSION_ERR | Open error | delete | SUCCESS |
| Two failures | auth, account, establish, open → SESSION_ERR | Open error | delete → CRED_ERR | CRED_ERR |
| Explicit close fails | auth, account, establish, open | Close error | explicit close → SESSION_ERR, delete | SUCCESS |
| End fails | auth, account, establish, open | Steps succeeded | close, delete | SUCCESS (end returns SYSTEM_ERR) |
| Abandon after open | auth, account, establish, open | No report | close → ABORT, skip delete | ABORT |

For `PAM_SESSION_ERR` at open or close, prove from the fixture that no
session remains active before deletion. Mark failed or skipped cleanup
as unresolved. Also inject an unexpected `PAM_INCOMPLETE` or
`PAM_SYSTEM_ERR` at open. Skip deletion and pass that exact status to end.

On the resume path the conversation first returns `PAM_CONV_AGAIN`.
Expect one visible request, two callback entries and one delivery after
readiness on the same handle. Cancel expects one entry and no delivery.
Flags are fixed. An out-of-order call fails locally. A missing or changed
replay stops the attempt without delivering an answer.

## Reproducing the checks

Use only an unprivileged user in a disposable **disconnected** Arch
x86-64 guest with the [pinned profile](../tests/native/profiles/arch-x86_64-gnu.json)
and [guest prerequisites](qualification.md). Start in a clean Git checkout
at the verified full revision. Run once with `T=1.88.0` and again with
`T=stable` in the corresponding guest and Rustup home.

```sh
set -eu
rustc +"$T" -vV
cargo +"$T" clippy --features client --all-targets --locked --offline -- -D warnings -D missing_docs -D clippy::undocumented_unsafe_blocks
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo +"$T" doc --features client --no-deps --locked --offline
cargo +"$T" test --features client --locked --offline --lib --test client
cargo +"$T" test --features client --locked --offline --doc
cargo +"$T" test --features client --locked --offline --release --lib --test client
cargo +"$T" test --features client --locked --offline --release --doc
python3 -B tests/client.py --toolchain "$T" --profile debug
python3 -B tests/client.py --toolchain "$T" --profile release
```

Client CI runs the Cargo checks and the synthetic starter binary.
For the generated starter, CI checks that Cargo builds Pamlume with only
`client` before and after the tests. The tests must enable exactly
`client` and `test-support`.

The [native comparison](../tests/client.py)
uses Bubblewrap and separate workers. Never invoke a worker directly.
Each run primes a fresh Cargo home with `cargo fetch --locked` from a
local `file://` Git mirror pinned to the 40-character checkout revision.
A cold cache requires this exception inside the disconnected guest.
Metadata, checks and builds use `--locked --offline`. In release runs,
both builds and the eight expected compiler rejections use `--release`.

## Recorded results

Both revisions used disposable offline Arch x86-64 KVM guests with Linux-PAM
`1.7.3-1`, Rust 1.88.0 and stable 1.100.1, debug and release.

- At `63633cd98df268c557923c517bd9b2293d46ea89`, 50 library tests,
  21 [client double tests](../tests/client.rs) and 23 doctests passed per
  combination. Fault injection covers failed start and end, malformed
  callbacks, reentry, allocation failures and ordinary unwinds.
- At `c71ac28d2e66ec8128c186fb642f5b230069b90c`, the
  [C reference](../tests/native/client_reference.c) matched the expected
  traces for 38 private cases. Rust workers in editions 2021 and 2024
  matched each trace, including call order, flags, callback and transfer
  counts, resource counters, end argument, result and disposal. The
  runner rejected a wrong fixture digest, changed end result, missing
  disposal and wrong application artifact identity.
- At that same revision, default, no-default, client and all-feature
  builds passed. All 15 group selections in each edition kept their
  exact exports alone and with [feature unification](https://github.com/rust-lang/cargo/blob/rust-1.88.0/src/doc/src/reference/features.md#feature-unification)
  alongside the other edition's application. Applications exported no
  `pam_sm_*` symbols. The compiler rejected imports with the feature off,
  `Send` and `Sync` bounds, and reuse after finish. That revision ran
  these rejection checks in the development profile for both runs.
  Release builds and runtime traces remain separate evidence.

These results cover only the private fixture. They give no evidence for
other stacks, vendor modules, installations, real accounts or hardware.
The [v0.1.0 module results](support.md#v010) remain separate.
