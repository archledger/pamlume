# Choose a Rust library for Linux-PAM

If PAM calls your code through hooks such as `pam_sm_open_session`,
you're [writing a module](#write-a-session-module). Consider Pamlume
if you want to select which callback groups to export and have Rust
check that you implemented each group in full.

If your code starts a PAM transaction, you're
[writing an application](#call-pam-from-an-application). For a service
you choose, start with pam-client or pam-client2.

This comparison covers the linked sources and APIs as of 29 December 2026.
Pamlume examples use [development commit `3821a48`](https://github.com/archledger/pamlume/tree/3821a48b6bc929bd79cba7f3af3926add3ad8ec1),
which is for synthetic tests only.
We didn't run the libraries side by side.

## Write a session module

Suppose your rule blocks new sessions during maintenance and has nothing
to clean up. You implement only the open hook. What happens on close?

| Module library | Macro and exported hooks | If you omit the close hook |
| --- | --- | --- |
| Pamlume `3821a48` | [`export_module!(Rule: Session)`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/src/module.rs#L217-L220), just the two session hooks | Compile error. [`Session`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/src/module.rs#L36-L47) requires `open_session` and `close_session`. |
| pamsm 0.5.5 | [`pam_module!`](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#244-249), all six | [`close_session` returns `SERVICE_ERR`](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#165-167). |
| pam-bindings 0.4.0 | [`pam_hooks!`](https://docs.rs/pam-bindings/0.4.0/src/pam/macros.rs.html#41-133), all six | [`sm_close_session` returns `PAM_IGNORE`](https://docs.rs/pam-bindings/0.4.0/src/pam/module.rs.html#255-257). |
| nonstick 0.1.2 | [`pam_export!`](https://docs.rs/nonstick/0.1.2/src/nonstick/libpam/module.rs.html#74-79), all six | [`close_session` returns `Err(ErrorCode::Ignore)`](https://docs.rs/nonstick/0.1.2/src/nonstick/module.rs.html#211-213). |
| nonstick2 0.1.5 | [`pam_export!`](https://docs.rs/nonstick2/0.1.5/src/nonstick2/libpam/module.rs.html#80-85), all six | [`close_session` returns `Err(ErrorCode::Ignore)`](https://docs.rs/nonstick2/0.1.5/src/nonstick2/module.rs.html#211-213). |

These defaults describe individual callbacks. Stack controls determine
the overall PAM result. To [port this rule from pam-bindings](migration-walkthrough.md),
return `Status::IGNORE` explicitly on close. Check [which other hooks
the stack uses](migration.md#inspect-the-original-module) before dropping them.

**Publishing on crates.io.** Consider [pam-bindings 0.4.0](https://docs.rs/crate/pam-bindings/0.4.0/source/Cargo.toml)
for a session module. It uses the MIT license and depends directly on
`libc` and `zeroize`. Pamlume has [no Cargo dependencies and sets
`publish = false`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/Cargo.toml).
It's GitHub-only, so you can't publish a crate on crates.io with Pamlume
as a [normal Git-only dependency](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#the-role-of-the-version-key).

**Non-UTF-8 arguments.** [pamsm converts arguments to Rust strings](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#227-239)
and returns `SERVICE_ERR` before your hook runs if conversion fails.
Pamlume's [`Arguments::as_slice()`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/src/context.rs#L318-L326) gives your hook
borrowed C strings with the original bytes, order, empty values and
duplicates. The other three libraries also pass `&CStr` arguments.

**Requester identity.** Pamlume's [`Context::requesting_user()`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/src/context.rs#L82-L103)
reads the unverified local or remote requester (`PAM_RUSER`) without
prompting. Use `cached_user()` for the target account and `remote_host()`
for the origin host. [Both tags predate the requester getter](compatibility.md#requesting-user-in-development).
The equivalent item in pam-bindings is [`RUser`](https://docs.rs/pam-bindings/0.4.0/pam/items/index.html).

## Call PAM from an application

| Goal | Application API |
| --- | --- |
| Choose a service and handle authentication and account checks separately | [pam-client 0.5.0](https://docs.rs/pam-client/0.5.0/pam_client/struct.Context.html) and [pam-client2 0.5.6](https://docs.rs/pam-client2/0.5.6/pam_client2/struct.Context.html) take a service name in `Context::new` and expose `authenticate` and `acct_mgmt`. |
| Run both checks in one call | In [pam 0.8.0](https://docs.rs/pam/0.8.0/src/pam/client.rs.html#77-92), `Client::authenticate` calls `acct_mgmt` once authentication succeeds. [pam-rs 0.9.5](https://docs.rs/pam-rs/0.9.5/src/pam_rs/client.rs.html#77-92) passes the same caller-supplied flags to both checks. |
| Use one library for modules and clients | [nonstick 0.1.2](https://docs.rs/nonstick/0.1.2/nonstick/trait.Transaction.html) covers authentication, account checks and token changes. [nonstick2 0.1.5](https://docs.rs/nonstick2/0.1.5/nonstick2/struct.LibPamTransaction.html) also tracks credential setup and session opening in the transaction type. |
| Call the C interface directly | [pam-sys 0.5.6](https://docs.rs/pam-sys/0.5.6/pam_sys/raw/fn.pam_open_session.html) exposes unsafe functions such as `raw::pam_open_session` taking a handle pointer and integer flags. |

The [pam-client guard](https://docs.rs/pam-client/0.5.0/pam_client/struct.Session.html)
and [pam-client2 guard](https://docs.rs/pam-client2/0.5.6/src/pam_client2/session.rs.html#160-198)
try to close an active session on drop and discard the result.
To report cleanup failures with either library, call `Session::close`
explicitly and check the result for errors.

The [pam package](https://docs.rs/crate/pam/0.8.0/source/Cargo.toml)
enables `client` by default and offers an optional [`module` feature](https://docs.rs/pam/0.8.0/src/pam/lib.rs.html#25-26).
The separate pam-bindings package also names its Rust library `pam`.

Pamlume's experimental `client` feature is off by default. Its
[unsafe `Transaction::start`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/src/client/transaction.rs#L139-L168)
accepts only the synthetic `pamlume-probe` service. It requires an
[isolated worker](client-consumer.md#one-attempt-per-worker) in a
disposable offline Linux-PAM 1.7.3 guest. To test a handler without
starting PAM, [try a conversation offline](client-consumer.md#try-a-conversation-offline).

## Try Pamlume without installing it

When using Pamlume as a Git dependency,
[pin the full commit SHA](choosing-a-revision.md#pin-a-development-commit)
and verify the resolved revision in your project's `Cargo.lock`.
This checkout uses `0.3.0` (unreleased). The preview and the development
snapshot `3821a48` below both use `0.2.0`.

| Pamlume revision | License | [Support limits](support.md) |
| --- | --- | --- |
| [v0.1.0 · `8982f74`](https://github.com/archledger/pamlume/blob/8982f74df8257ec09bfb69dad43fed0da1899627/Cargo.toml) | GPL-3.0-or-later | Stable module release and rollback point for the [listed builds](support.md#v010) |
| [v0.2.0 · `980f2d0`](https://github.com/archledger/pamlume/blob/980f2d0354d0a08b9a28063fa705fd0a08d98067/Cargo.toml) | GPL-3.0-or-later | Developer preview for synthetic tests only |
| [Development · `3821a48`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/Cargo.toml) | MIT OR Apache-2.0 | Synthetic tests only |

Each [starter](../starter/README.md#starter-compatibility) pins its own
library revision. Keep the generated manifest and lockfile together.
Never install or load development or preview modules, change PAM policy
or supply credentials for these exercises.

On Linux, use Rust 1.88 or later, Cargo, a C linker and the Linux-PAM
development headers and library. Run this as an unprivileged user from
the root of the Pamlume development checkout. Generated projects
[lack this example](troubleshooting.md#check-the-maintenance-example-offline).

```sh
cargo test --example maintenance --locked --offline
```

Expect [three passing tests](multi-group-testing.md#check-all-three-tests).
The [maintenance rule](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/examples/maintenance.rs)
returns `SESSION_ERR` on open for `maintenance` and `SERVICE_ERR` for a
single byte `0xff`. It explicitly returns `IGNORE` on close for both.
The tests call the rule directly without invoking PAM.

For module tests at `3821a48`, enable [`test-support`](testing.md#use-the-development-feature).
[`assert_messages`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/tests/support/script.rs#L8-L44)
checks an outgoing batch's count, order, styles and exact text bytes.
[`Script`](https://github.com/archledger/pamlume/blob/3821a48b6bc929bd79cba7f3af3926add3ad8ec1/tests/support/script.rs#L46-L85)
replays username requests and display operations. Neither helper supplies
[batch replies](testing.md#batch-conversations) or drives native callbacks.
