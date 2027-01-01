# Test policy without a PAM transaction

## Test cached target and requester values

The [identity policy example](https://github.com/archledger/pamlume/blob/6c09992fc9a622b3fbc4786a562d048e2f25edde/tests/identity_policy.rs)
reads the target with `cached_user()` and the requester with
`requesting_user()`. Each field owns the result of its own read.
`check_account` and `open_session` pass these values to private decision
functions. This example owns no session resources, so `close_session`
returns `IGNORE` without reading either item. The tests supply synthetic
values directly.

From the root of the development checkout containing the example, run the
following offline with Rust 1.88 or later, Cargo, a C linker and runtime,
and the Linux-PAM development library.

```sh
cargo test --locked --offline --test identity_policy
```

Expect three passing tests. They check target and requester roles, exact
name bytes, lookup errors and repeated decisions. Lookup errors take
precedence over name checks, with the target error first if both reads
fail. An absent requester is optional. A present but empty requester
triggers a failure. Neither policy grants access based on an unverified name.
Cargo compiles the callback adapters. Actual PAM reads, callback dispatch
and stack decisions are outside these tests.

To start a standalone module from this policy, run
`sh starter/create.sh --identity ../pam-identity` in a checkout containing
the identity starter. It copies the policy and its three tests into
`../pam-identity/src/lib.rs`. From that project, run `cargo fetch --locked`
once, then `cargo test --lib --locked --offline`.

To run it as a downstream integration test, copy the linked file into a separate
copy of your module project as `tests/identity_policy.rs`. Use a Pamlume
GitHub dependency with both getters. The tested `rev` is
`b3aaae52836bb45b78f328f9b026af2f0034b832`. The v0.2.0 tag and default
starter pin predate `requesting_user()`. If you change the pin in
`Cargo.toml`, run `cargo fetch` while connected to update the lockfile and
cache the dependency. From your module root, run
`cargo test --locked --offline --test identity_policy`.

To test your own rule, put the input fields and decision function beside
your callback in `src/lib.rs`. Have the callback pass its owned lookup
results to that function. Keep your existing module registration.
In a neighboring `#[cfg(test)] mod tests`, construct the fields directly
and call the same private function through `super`. For example, the worked
account rule returns `Status::USER_UNKNOWN` for `target: Ok(None)` and
`requester: Ok(Some(c"ordinary".to_owned()))`. Assert the returned status
and run `cargo test --locked --offline --lib` to exercise your module's rule.

## Script ordered interactions

Take a `&mut impl UserSource` in the function that decides how to handle a
name. The module passes its borrowed `Context`. A test can pass a script
instead. Use `DisplaySink` separately for code that sends notices or errors.

For the [scripted authentication starter](https://github.com/archledger/pamlume/blob/8cedd98f6427c2a19ab3563d407ec5b5da548522/starter/README.md#scripted-authentication-starter),
use a verified checkout where both `rev` values in
`starter/scripted/Cargo.toml.in` start with `506550e`. The generator at
`506550e` still pins `b054716`, which has `run_step` but lacks
`from_expectations`. Updating an existing project’s pin leaves its tests unchanged.
Run `sh starter/create.sh --scripted ../pam-scripted`.
In `../pam-scripted`, run `cargo fetch --locked`, then
`cargo test --lib --locked --offline`.
Expect seven passing tests covering username requests, notices and
credential operations. CI checks that all four module starters build with no
`pamlume` features before and after testing. During `cargo test --lib`,
session, identity and password use no features and scripted uses only
`test-support`.

To replay just the pending notice, run
`cargo test --lib --locked --offline -- --exact tests::pending_notice_waits_for_each_resume`.
Check for that test name and `1 passed`. The test passes `notice` directly
to the policy. Each `Expectation::Info` pairs the expected notice text
with the result for that invocation.
[Replay a pending notice](https://github.com/archledger/pamlume/blob/8cedd98f6427c2a19ab3563d407ec5b5da548522/starter/README.md#replay-a-pending-notice)
to see how a skipped resume at step 3 points to `script.run`, a changed
notice at step 1 points to `source.info` and a premature retry at step 2
points to the first `script.run_step`. CI replays all three edits in a
temporary copy, checks the step and source line, then verifies that the
test passes after each restoration.
The generated manifest enables the fixture for tests.

### Use the development feature

Choose a verified GitHub commit whose `Cargo.toml` lists `test-support`
under `[features]`. Follow the [revision guide](https://github.com/archledger/pamlume/blob/7c8bccaa20b89e11c97bcfc62f0a25daf1b3716f/docs/choosing-a-revision.md#pin-a-development-commit)
to get the dependency line with its full commit hash. In your project's
`Cargo.toml`, use that line under `[dependencies]`. Copy it under
`[dev-dependencies]` with the same dependency name, Git URL and revision.
Add `features = ["test-support"]` to the dev entry only. For example,
replace both occurrences of `VERIFIED_FULL_SHA` with the hash from the guide.

```toml
[dependencies]
pamlume = { git = "https://github.com/archledger/pamlume", rev = "VERIFIED_FULL_SHA" }

[dev-dependencies]
pamlume = { git = "https://github.com/archledger/pamlume", rev = "VERIFIED_FULL_SHA", features = ["test-support"] }
```

In each example, replace the entire `pub mod script { ... }` block
with this import. Keep the other imports. If you renamed the dependency,
replace `pamlume` in both places. No fixture file is needed.

```text
use pamlume::test_support as script;
```

Keep fixture imports in your tests. The feature is disabled by default and
independent of `client`. With Cargo resolvers 2 and 3, a dev entry alone
enables the fixture when building targets that need dev dependencies, such
as integration tests. Other selected workspace packages can also enable
it. Resolver 1 can unify dev features even in ordinary builds.
[Cargo feature resolution](https://doc.rust-lang.org/cargo/reference/resolver.html#feature-resolver-version-2)

### Use a copied fixture

The v0.1.0 and v0.2.0 tags and the session and identity starter pins predate the feature.
If your pin contains `UserSource`, `DisplaySink` and `tests/support/script.rs`,
copy that file from the same verified revision into your project's
`tests/support/` directory. Keep your usual `pamlume` dependency. The
[v0.1.0 getting-started pin](https://github.com/archledger/pamlume/blob/c3116d54087756558454dd00f1dbd55b85ea58c1/docs/getting-started.md)
predates both traits and the fixture.

When updating an existing copy, change a private `mod script` to
`pub mod script` at the root of the integration test. Otherwise an unused
constructor can trigger `dead_code` and fail builds with `-D warnings`.
This exposes the fixture only inside the test crate.

### Run the synthetic test

For either setup, save the first test as `tests/downstream.rs`. Run
`cargo fetch` online from the project root to cache the dependency and
update `Cargo.lock`. Confirm the recorded Git commit
matches your pin, then run `cargo test --locked --offline --test downstream`.
Expect one passing test. It checks the decision before and after resuming
a synthetic username request, then checks the outcomes of two display calls.

```rust,test_harness
pub mod script {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/script.rs"
    ));
}
use pamlume::{DisplaySink, MessageOutcome, Status, UserAcquisition, UserSource};
use script::{Script, Step};

fn decide(source: &mut impl UserSource) -> Status {
    match source.acquire_user(None) {
        Ok(UserAcquisition::Silent) => Status::AUTHINFO_UNAVAIL,
        Ok(UserAcquisition::Pending) => Status::INCOMPLETE,
        Ok(UserAcquisition::Name(_)) => Status::PERM_DENIED,
        Err(_) => Status::SERVICE_ERR,
    }
}

#[test]
fn pending_input_requires_explicit_resumption() {
    let mut user = Script::new([
        Step::User(None, Ok(UserAcquisition::Pending)),
        Step::User(None, Ok(UserAcquisition::Name(c"sample".to_owned()))),
    ]);
    assert_eq!(decide(&mut user), Status::INCOMPLETE);
    assert_eq!(user.calls(), 1);
    // The application explicitly resumes the same operation.
    assert_eq!(decide(&mut user), Status::PERM_DENIED);
    user.finish();

    let mut notices = Script::new([
        Step::Info(Ok(MessageOutcome::Silent)),
        Step::Error(Ok(MessageOutcome::Accepted)),
    ]);
    assert_eq!(notices.info(c"Checking"), Ok(MessageOutcome::Silent));
    assert_eq!(notices.error(c"Denied"), Ok(MessageOutcome::Accepted));
    notices.finish();
}
```

A name alone never grants access. An empty name is present. A silent
cache miss returns `Silent` without prompting. Defer pending input only
when the operation can safely resume on the same handle with the same
flags and prompt.

Each script consumes one queue in order. A wrong operation or optional
prompt panics with `unexpected operation`. A call after the queue is
empty panics with `extra operation`. Call `finish()` explicitly to catch
a skipped step as `missing operation`. `Script::new` ignores display text.

### Check for skipped steps on early returns

Choose a development commit with `pub fn run` in `tests/support/script.rs`.
Enable `test-support` only in the dev entry or copy the fixture from that
same commit. Keep using `finish()` on v0.2.0 and the older scripted starter pin
`644bcc9`. Both predate `Script::run`.

`run` consumes the script and calls your closure once. It checks for unused
steps before returning the closure's result, even for an early `Err` from
`?`. If the closure panics, the panic propagates without a completion check.
Resume pending operations explicitly.

In `tests/downstream.rs`, change `let mut notices` to `let notices` and
replace the two notice assertions and `notices.finish()` with this block.

```text
notices.run(|sink| {
    assert_eq!(sink.info(c"Checking"), Ok(MessageOutcome::Silent));
    assert_eq!(sink.error(c"Denied"), Ok(MessageOutcome::Accepted));
});
```

Run `cargo test --locked --offline --test downstream`. Expect one pass.
Remove the `sink.error` assertion and rerun to see `missing operation`.
Restore the assertion to pass again.

### Locate a failed step

Pin a development commit containing `Script::with_step_numbers` and enable
`test-support` in your dev dependency, or copy `tests/support/script.rs`
from that commit.

In the example above, change `notices.run` to `notices.with_step_numbers().run`.
Skip `sink.error` again and rerun the test. The panic now says
`missing operation at step 2`. Restore the assertion and rerun to check
that the script passes.

Count from one across user, info and error calls. Each explicit retry after
a pending result uses another step. For an unexpected or extra operation,
the number identifies the attempted call. For a missing operation, it
identifies the first unused step. Without `with_step_numbers()`, the messages
stay unchanged.

With a development pin or copied fixture that includes caller tracking,
Rust reports the line of the failing call even without step numbers.
For direct, statically dispatched calls, a wrong operation points to the
user or display call in your policy. A skipped step points to `run` or
`finish`, and a wrong text count points to `new_with_display_text`.
Calls through trait objects or function pointers can point inside the fixture.

### Check one operation per policy call

Use `Script::run_step` only when each invocation should make exactly one
user or display call. Pin a development commit containing this method and
enable `test-support`, or copy `tests/support/script.rs` from that commit.

In the downstream test above, replace the two calls to `decide` and the
manual count check with the following lines. Keep the final `user.finish()`
to check for unused steps.

```text
assert_eq!(user.run_step(decide), Status::INCOMPLETE);
// Explicitly resume after the pending result.
assert_eq!(user.run_step(decide), Status::PERM_DENIED);
```

Each `run_step` checks the call count when the policy returns, even on
`Err`. A policy that retries immediately can consume both steps and pass
`finish()`. With `with_step_numbers()`, the first `run_step` catches that
retry as `extra operation in run_step at step 2`.

### Check exact display text

Choose a development pin with `Script::new_with_display_text` in
`tests/support/script.rs`. The earlier scripted starter pin
`b05471647a2232ff06f22e87d39493bc4b68d6cd` supports the first two examples with
explicit `finish()` calls, as do four earlier pins.
`7cf69e0e3254ef47f7e662e7b65081d8578fa8a0` supports caller tracking but
predates `run_step`.
`e77c3d81c1833fde5fe57e81ebd65174fb131076` supports step numbers but predates
caller tracking. Both `130b68defb656d3da5705f639762c3f6fe487a15` and
`644bcc965c947b2978e6d1367cec6323a1e2b213` predate step numbers.
Save this separate test as `tests/display.rs`, using the
same feature substitution or copied fixture. Run
`cargo test --locked --offline --test display` and expect one passing test.

```rust,test_harness
pub mod script {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/script.rs"
    ));
}
use pamlume::{DisplaySink, MessageOutcome};
use script::{Script, Step};

#[test]
fn submits_notices_in_order() {
    let mut notices = Script::new_with_display_text(
        [
            Step::Info(Ok(MessageOutcome::Silent)),
            Step::Info(Ok(MessageOutcome::Accepted)),
        ],
        [c"Checking", c"Done"],
    );
    assert_eq!(notices.info(c"Checking"), Ok(MessageOutcome::Silent));
    assert_eq!(notices.info(c"Done"), Ok(MessageOutcome::Accepted));
    notices.finish();
}
```

Supply one literal per `Info` or `Error` in order. Skip `User` steps.
Too few or too many texts panic at construction. Swapping these notices
causes `unexpected operation` even though both use `info`. The script
checks the exact bytes submitted to the sink on silent, pending and
failed calls too. Even `Accepted` cannot prove anyone saw a message.

### Check selected messages

Use `Script::from_expectations` when only some messages need exact wording.
Pair each required text with its result. Wrap other operations in
`Expectation::Step` to check the display style or the exact username prompt.
Here the progress text can vary, but the final notice must say `Done`.

Pin a development commit containing `Expectation` and `Script::from_expectations`.
The current scripted starter pin `506550e` includes both. Save this test as
`tests/mixed.rs` with the same feature import or copied fixture. Run
`cargo test --locked --offline --test mixed` and expect one passing test.

```rust,test_harness
pub mod script {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/script.rs"
    ));
}
use pamlume::{DisplaySink, MessageOutcome::Accepted};
use script::{Expectation, Script, Step};

#[test]
fn checks_only_the_final_notice_text() {
    let mut notices = Script::from_expectations([
        Expectation::Step(Step::Info(Ok(Accepted))),
        Expectation::Info(c"Done", Ok(Accepted)),
    ]);
    assert_eq!(notices.info(c"Checking 2 items"), Ok(Accepted));
    assert_eq!(notices.info(c"Done"), Ok(Accepted));
    notices.finish();
}
```

The fixture never logs arguments. Use synthetic values for all prompts and
scripted results. These tests exercise policy decisions without credentials
or native PAM calls. Linking tests
still requires the system Linux-PAM development library and C runtime.
Run `cargo test --locked --offline --test interaction` in Pamlume to test
the same decision function used in the private guest stack. Only that
stack verifies actual prompt counts, cache state and callback behavior.
Run native fixtures exclusively in a disposable offline VM.

## Single input prompts

Use `Context::prompt` for one literal message. Keep prompts nonsensitive.
`Echo::Off` requests hidden input from the application. Treat both echo
styles as sensitive. The reader may inspect an empty or non-UTF-8 response
through `Reply::expose_bytes`. Never log it. Any copies are yours to protect
and dispose of. A reply supplies no proof of identity.

`PAM_SILENT` skips both the application and the reader. Only `PAM_CONV_AGAIN`
yields `PromptOutcome::Pending`. The application can abandon the transaction
or resume it as described above with the same echo style. A successful null
reply yields `Error::InvalidOutput`. Neither pending input nor errors invoke
the reader. The request leaves the authentication token untouched.

The offline `stack-prompt` service compares a non-granting Rust handler
with direct C calls on independent handles. It interleaves a second
transaction between deferral and resumption, ends that second transaction
while pending, and checks exact event order and counts without printing
reply bytes. Rust unit tests separately observe cleanup during unwinding.

## Batch conversations

`tests/batch_conversation.rs` uses the frozen v0.2.0 module API.
The v0.1.0 release predates `Context::converse`. You need Rust 1.88.0
or later, Cargo, a C linker and runtime, and the Linux-PAM development
library. Run the test from the root of a checkout containing the example.

```sh
cargo test --locked --offline --test batch_conversation
```

A development checkout containing `replay_pending_form` runs seven cases,
including two deferrals followed by cancellation (`ABORT`).
Cargo compiles the exported hooks. The tests check message positions and
policy with synthetic inputs, without invoking the hooks or calling PAM.

To replay a pending form in the development checkout, run

```sh
cargo test --locked --offline --test batch_conversation -- --exact replay_pending_form
```

Expect `1 passed` and `6 filtered out`. The replay explicitly calls the
private `request_form` helper twice. The `authenticate` hook uses the same
helper. On each call the test checks all
four message styles and their exact bytes in order. The pending request
returns `INCOMPLETE` with zero reply reads. The next request reads slots
1 and 3 in order and returns `AUTH_ERR` for an empty label and a nonempty
code. This synthetic test does not exercise native callbacks, message
delivery or reply cleanup.

To see the text check fail, remove the trailing space from the label prompt
in the `FORM` constant only. Run the focused command and look for
`unexpected form message order or text`. Restore the space and rerun it.

In your own test, replace the manual comparison in `check_form` with
`script::assert_messages(messages, &expected)`. Define `expected` independently
of `FORM`, listing the module-side `Message` values in order. Removing the
same trailing space then reports `unexpected text at message 2`. Positions
start at one and include displays. Diagnostics omit message contents.

Choose a development pin containing `assert_messages` for either setup.
Import `pamlume::test_support as script` with the dev dependency's
`test-support` feature enabled, or copy `tests/support/script.rs` as described
in [Script ordered interactions](#script-ordered-interactions). The helper
compares styles and exact text bytes and accepts empty batches.

The `authenticate` hook calls `Context::converse` once per invocation.
`Replies::get` uses zero-based message indices. Displays occupy 0 and 2,
so read the label at 1 and the code at 3. The form requests echo for
the label and no echo for the code. The application controls actual
visibility. The reader borrows bytes through `Reply::expose_bytes`
without copying, logging or decoding them. It returns only field states.
The non-UTF-8 reply `b"\xff"` counts as nonempty.

Pamlume rejects missing prompt replies before calling the reader. The
example also checks for a missing field in case it selects a display or
an out-of-range index. It has no verifier and never grants access.

| Conversation outcome | Status from `authenticate` |
| --- | --- |
| `Silent` | `AUTHINFO_UNAVAIL` |
| `Pending` | `INCOMPLETE` |
| `InvalidResponse` or a missing field | `CONV_ERR` |
| Both fields present, at least one empty | `AUTH_ERR` |
| Both fields nonempty | `CRED_INSUFFICIENT` |
| `Access` with PAM status `CONV_ERR` or `ABORT` | The same status |
| `InvalidCount` or any other `Access` (including raw `INCOMPLETE`) | `SERVICE_ERR` |

Only `PromptOutcome::Pending` defers the decision. Pamlume never retries
automatically. To resume, the application must explicitly repeat the
operation on the same handle with the same flags. On re-entry the hook
submits the full form in the same order.

The isolated `stack-conversation` service compares one Rust module and
one C caller on separate handles. Both submit the same four-message
form and a 32-field request. The callback checks the vector length, each
style and literal, and one call per non-silent operation. A pending
request resumes on the original handle with the same complete form.
Only three successful reads are expected across 12 operations per caller.
The Rust fixture checks its reader count on each return, including zero
reads on cancellation, malformed output, pending input or silence. The
transcript records statuses and counts only. Run this service solely
inside the disposable offline guest.

Rust tests separately check that the original array and each synthetic
string are cleared and released once, including on a reader panic or
invalid response metadata. See [batch ownership](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/docs/ownership.md#when-to-submit-a-batch).

## Test prompt and password decisions

In a checkout containing `tests/prompt_password.rs`, run
`cargo test --locked --offline --test prompt_password`. This command
compiles the example and tests its policies with synthetic outcomes.
The tests never invoke the exported hooks or call PAM.

In a development checkout containing the following test, replay just the
session-label request by running

```sh
cargo test --locked --offline --test prompt_password -- --exact replay_pending_label_prompt
```

Expect `1 passed` and `5 filtered out`. The first call to `request_label` receives a synthetic
`Pending` and returns `INCOMPLETE`. The test explicitly calls the same
policy again. Both operations check the echo style and exact prompt text.
The second passes three synthetic bytes, including invalid UTF-8, to the
policy's reader. It checks the raw byte count before returning the reply
outcome. The policy returns `CRED_INSUFFICIENT`.

To see a mismatch, remove only the trailing space from the prompt literal
in `request_label` and rerun the focused command. The assertion reports
`unexpected label prompt` without printing the prompt or reply bytes.
Restore the space and rerun to see `1 passed`. These synthetic calls
do not exercise PAM, callback delivery or native cleanup.

The policy takes a `FnOnce` operation, so it can request at most one
prompt per call. The authentication hook forwards the echo style and
message to `Context::prompt` and passes the borrowed reply bytes to the
same reader.

The authentication hook calls `Context::prompt` once per invocation for
a session label. Under `PAM_SILENT` it skips the conversation and reader.
Otherwise the application decides whether to display the prompt.
Only `PromptOutcome::Pending` warrants returning `Status::INCOMPLETE` here.
Keep irreversible work out of the path that runs again on resumption.
An empty label, silence and a conversation error each have their own
outcome. Even a nonempty label supplies no credentials.

The password hook selects `acquire_old` during the preliminary check and
`acquire_new` during update. Either can prompt on a cache miss unless
`PAM_SILENT` applies. Neither reader inspects the password. A cached
replacement may be unconfirmed. The example never updates an account or
infers pending input from `AUTHTOK_ERR`.
