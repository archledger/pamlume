# Choose a Rust library for Linux-PAM

If you implement service hooks such as `pam_sm_open_session`, you're
writing a **module**.
[Pamlume at `2392545`](https://github.com/archledger/pamlume/tree/2392545f91ac4622e69afd2acf179f8ac768cb6a)
has no Cargo dependencies and lets you export just the callback groups
you need. Rust checks that you implemented each group in full.
If your application starts a PAM transaction,
[compare application APIs](#call-pam-from-an-application).

This guide compares the linked versions' APIs and source code.
We didn't run the libraries side by side.

## Write a session module

Suppose your rule blocks new sessions during maintenance and has nothing
to clean up. You implement only the open hook. What happens on close?

| Module library | Macro and exported hooks | If you omit the close hook |
| --- | --- | --- |
| Pamlume | [`export_module!(Rule: Session)`](../src/module.rs), just the two session hooks | Compile error. `Session` requires `open_session` and `close_session`. |
| pamsm 0.5.5 | [`pam_module!`](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#244-249), all six | [`close_session` returns `SERVICE_ERR`](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#165-167). |
| pam-bindings 0.4.0 | [`pam_hooks!`](https://docs.rs/pam-bindings/0.4.0/src/pam/macros.rs.html#41-133), all six | [`sm_close_session` returns `PAM_IGNORE`](https://docs.rs/pam-bindings/0.4.0/src/pam/module.rs.html#255-257). |
| nonstick 0.1.2 | [`pam_export!`](https://docs.rs/nonstick/0.1.2/src/nonstick/libpam/module.rs.html#74-79), all six | [`close_session` returns `Err(ErrorCode::Ignore)`](https://docs.rs/nonstick/0.1.2/src/nonstick/module.rs.html#211-213). |
| nonstick2 0.1.5 | [`pam_export!`](https://docs.rs/nonstick2/0.1.5/src/nonstick2/libpam/module.rs.html#80-85), all six | [`close_session` returns `Err(ErrorCode::Ignore)`](https://docs.rs/nonstick2/0.1.5/src/nonstick2/module.rs.html#211-213). |

These defaults describe individual callbacks. Stack controls determine
the overall PAM result. To [port this rule from pam-bindings](migration-walkthrough.md),
return `Status::IGNORE` explicitly on close. Check [which other hooks
the stack uses](migration.md#inspect-the-original-module) before dropping them.

**Try a non-UTF-8 argument.** [pamsm converts arguments to Rust strings](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#227-239)
and returns `SERVICE_ERR` before your hook runs if conversion fails.
Pamlume's [`Arguments::as_slice()`](../src/context.rs) gives your hook
borrowed C strings with the original bytes, order, empty values and
duplicates. The other three libraries also pass `&CStr` arguments.

**Need the requesting username?** [pam-bindings exposes `RUser`](https://docs.rs/pam-bindings/0.4.0/pam/items/index.html).
Pamlume at `2392545` and the v0.2.0 tag have no `PAM_RUSER` getter.
[This development checkout](compatibility.md#requesting-user-in-development)
adds `Context::requesting_user()` for the local or remote requester.
`Context::remote_host()` reads the origin host (`PAM_RHOST`).

## Call PAM from an application

| Goal | Application API |
| --- | --- |
| Handle authentication and account checks separately | [pam-client 0.5.0](https://docs.rs/pam-client/0.5.0/pam_client/struct.Context.html) exposes `authenticate` and `acct_mgmt`. Its [session guard](https://docs.rs/pam-client/0.5.0/pam_client/struct.Session.html) normally closes the session on drop. |
| Run both checks in one call | In [pam 0.8.0](https://docs.rs/pam/0.8.0/src/pam/client.rs.html#77-92), `Client::authenticate` calls `acct_mgmt` once authentication succeeds. |
| Use one library for modules and clients | [nonstick 0.1.2](https://docs.rs/nonstick/0.1.2/nonstick/trait.Transaction.html) covers authentication, account checks and token changes. [nonstick2 0.1.5](https://docs.rs/nonstick2/0.1.5/nonstick2/struct.LibPamTransaction.html) also tracks credential setup and session opening in the transaction type. |
| Call the C interface directly | [pam-sys 0.5.6](https://docs.rs/pam-sys/0.5.6/pam_sys/raw/fn.pam_open_session.html) exposes unsafe functions such as `raw::pam_open_session` taking a handle pointer and integer flags. |

The [pam package](https://docs.rs/crate/pam/0.8.0/source/Cargo.toml)
enables `client` by default and offers an optional [`module` feature](https://docs.rs/pam/0.8.0/src/pam/lib.rs.html#25-26).
The separate [pam-bindings package](https://docs.rs/crate/pam-bindings/0.4.0/source/Cargo.toml)
also names its Rust library `pam`.

Pamlume's experimental [`client` feature](client-consumer.md) is off by
default. Its unsafe start is limited to the synthetic `pamlume-probe`
service in a disposable offline Linux-PAM 1.7.3 guest.

## Try Pamlume without installing it

Pamlume is GitHub-only. If you plan to publish your module on crates.io,
[normal dependencies must be available there](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#the-role-of-the-version-key).
For a session module, consider [pam-bindings 0.4.0](https://docs.rs/crate/pam-bindings/0.4.0/source/Cargo.toml).
It uses the MIT license and depends directly on `libc` and `zeroize`.

[Pin the exact commit](choosing-a-revision.md) when using Pamlume.
The stable v0.1.0 release and the v0.2.0 developer preview both use
`GPL-3.0-or-later`. The [session starter](../starter/README.md) pins
Pamlume at `e2957b9` as its only Cargo dependency. That commit and
`2392545` both report version `0.2.0` and offer `MIT OR Apache-2.0`.

On Linux, use Rust 1.88 or later, a C linker and the Linux-PAM development
headers and library. From the root of the development checkout, run as
an unprivileged user.

```sh
cargo test --example maintenance --locked --offline
```

Expect three passing tests. The [maintenance rule](../examples/maintenance.rs)
returns `SESSION_ERR` on open for `maintenance` and `SERVICE_ERR` for a
single byte `0xff`. It explicitly returns `IGNORE` on close for both.
The tests call the rule directly.

Use development and preview builds only for synthetic tests. Never
install or load them, change PAM policy or supply credentials. See the
[support limits](support.md).
