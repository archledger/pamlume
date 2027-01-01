# Pamlume

Build **Linux-PAM modules in Rust** with no Cargo dependencies. Test your
authentication, account, password and session rules offline. Use
`export_module!` to choose which callbacks your `cdylib` exports.

[Session starter](starter/README.md#session-starter) ·
[Account and session starter](starter/README.md#account-and-session-starter) ·
[Scripted authentication starter](starter/README.md#scripted-authentication-starter) ·
[Password phase starter](starter/README.md#password-phase-starter) ·
[Module cookbook](docs/module-cookbook.md) ·
[Compare Rust PAM libraries](docs/comparison.md) ·
[All guides](docs/README.md)

[![CI on main](https://github.com/archledger/pamlume/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/archledger/pamlume/actions/workflows/ci.yml)

Pamlume is GitHub-only. On `main`, choose [MIT or Apache-2.0](#license).
The [v0.1.0 and v0.2.0 tags](#choose-a-revision) retain GPL-3.0-or-later.

## Try a module without installing it

Use an unprivileged Linux shell with Git, GnuPG, Rust 1.88.0 or later,
Cargo, a C linker and the Linux-PAM development headers and library
(`libpam.so`).

1. Clone `main` from GitHub while online.

   ```sh
   git clone --branch main https://github.com/archledger/pamlume.git &&
     cd pamlume
   ```

2. Run only the first code block in the [revision guide](docs/choosing-a-revision.md#pin-a-development-commit)
   to verify the clean checkout, signature and licenses.
   Match the signing fingerprint against one you trust independently.
   For commits signed by GitHub, [find its public key in the signature guide](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification).
   Stop if any check fails. If all checks pass, return here for step 3.
   The maintenance test needs no separate project.

3. Test the [maintenance example](examples/maintenance.rs) offline from
   the checkout root.

   ```sh
   cargo test --example maintenance --locked --offline
   ```

Expect `3 passed` and `0 failed`. The tests call the Rust policy directly
with synthetic inputs, without credentials or a PAM transaction. With
`maintenance` as the only argument, the rule denies account checks and
session starts and leaves cleanup alone. Never install or load the example
or change live PAM policy.

[Walk through the results](docs/multi-group-testing.md) ·
[Troubleshoot a module](docs/troubleshooting.md) ·
[Report vulnerabilities privately](SECURITY.md#reporting-a-vulnerability)

## Start your own session module

See [generator help](starter/README.md#generator-help) to list all five starters.

The [session starter](starter/README.md) creates a separate project with
a pinned Pamlume commit as its only dependency. Start at the root of the
[verified checkout](#try-a-module-without-installing-it) and use a new
directory beside it. The first `cargo fetch` needs GitHub.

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

Expect three passing tests. Edit `../pam-session/src/lib.rs` to change
the rule. Use synthetic inputs only. Never install or load the module.

To test separate rules for target and requester names, choose the
[account and session starter](starter/README.md#account-and-session-starter).
To resume a username request or check the exact text of a pending notice,
generate the
[scripted authentication starter](starter/README.md#scripted-authentication-starter).
The [password phase starter](starter/README.md#password-phase-starter)
lets you test preliminary and update decisions without handling a token.

## Choose a revision

| Goal | Start here | License |
| --- | --- | --- |
| Try development code | [Pin this checkout](docs/choosing-a-revision.md#pin-a-development-commit) | MIT or Apache-2.0 |
| Evaluate prompts and password handling in isolation | [v0.2.0 developer preview](https://github.com/archledger/pamlume/releases/tag/v0.2.0) | GPL-3.0-or-later |
| Build against the stable rollback point | [v0.1.0 session tutorial](docs/getting-started.md) | GPL-3.0-or-later |

This checkout uses Pamlume `0.3.0` (unreleased). Check the license at the
**exact commit** you use. The preview and earlier development commits
share version `0.2.0` under different licenses.
Use development and preview builds for synthetic tests only. Never install
them, edit live PAM policy or rely on them for login or unlock.
See [what changed](CHANGELOG.md) and the [migration guide](docs/migration.md).

Pamlume v0.1.0 has runtime evidence for four x86-64 glibc builds.
Installation and hardware trials with Irlume cover only the Arch and
Fedora families. See the [support table](docs/support.md#v010) for
exact versions and exclusions.

The experimental `client` feature adds [transaction support](docs/client-consumer.md)
for one synthetic Linux-PAM 1.7.3 service in a disposable offline guest.
It is disabled by default. Read the [unsafe start contract](docs/client-design.md#ownership)
before enabling it. The v0.1.0 release covers modules only.
You can [try a conversation offline](docs/client-consumer.md#try-a-conversation-offline)
or [generate a client starter](starter/README.md#client-starter) to test
your own handler without starting a transaction.

On a development pin with `test-support`, you can import `Script` and `Step`
into your module's tests to script username and display outcomes. Enable
the feature on your dev dependency. [Test an ordered interaction](docs/testing.md#script-ordered-interactions).

## Writing a module

Implement every method of each group you select. Call `export_module!` once
at module scope. Only the selected groups contribute PAM exports. For example,
both callbacks in this compile-checked session module report failure:

```rust
use pamlume::export_module;
use pamlume::{Arguments, Context, Session, SessionFlags, Status};

struct Refuse;

impl Session for Refuse {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }
}

export_module!(Refuse: Session);
```

If registration fails, check the `:` after the module type. List each group
once, using bare names separated by commas, as in
`export_module!(Module: Account, Session);`.

The [`export_module!` examples](src/module.rs) show how to fix these errors.

- For `E0277` at registration, implement the named group trait for your module.
- For `E0046`, add the missing callback to the `impl`.
- For `E0053`, match the trait's parameter and return types. In particular,
  use `AuthFlags` for `authenticate` and `CredentialFlags` for `set_credentials`.
- For `E0185`, remove the `self` parameter. Callbacks take `&mut Context<'_>`
  first and return `Status`.

For `E0428` or a duplicate `pamlume_module_registration` symbol, see
[Troubleshooting a PAM module](docs/troubleshooting.md).

Build the examples with `cargo build --examples --locked --offline`.
Each produces a separate `cdylib` that reports failure or defers.
Never install or load these examples. You can
[check their exports](#checking-module-exports) offline.

For a single group, see [session](examples/session.rs),
[account](examples/account.rs),
[authentication and credentials](examples/authentication.rs) and
[password phases](examples/password.rs).

The [maintenance example](examples/maintenance.rs) registers two groups with
`export_module!(Maintenance: Account, Session)`. Its callbacks share no state
and can run in any order.

- With no arguments, `check_account` and `open_session` both return `IGNORE`.
- With `maintenance` as the only argument, `check_account` returns
  `PERM_DENIED` and `open_session` returns `SESSION_ERR`.
- Both return `SERVICE_ERR` for any other argument list.
- `close_session` always returns `IGNORE` because the module has no resources
  to release.

Run the pure policy tests with
`cargo test --example maintenance --locked --offline`.
In the [offline walkthrough](docs/multi-group-testing.md), trace a
repeated argument through the policy and fix a missing group in the
export check.

| Trait and method | Export | Input |
| --- | --- | --- |
| `Authentication::authenticate` | `pam_sm_authenticate` | `AuthFlags::disallow_null_token()` reports the caller's restriction. |
| `Authentication::set_credentials` | `pam_sm_setcred` | `CredentialFlags::operation()` selects establish, delete, reinitialize or refresh. |
| `Account::check_account` | `pam_sm_acct_mgmt` | `AccountFlags::disallow_null_token()` exposes the flag. The author chooses the status. |
| `Session::open_session` | `pam_sm_open_session` | `SessionFlags` describes the opening call. |
| `Session::close_session` | `pam_sm_close_session` | `SessionFlags` describes the closing call. |
| `Password::change_token` | `pam_sm_chauthtok` | `PasswordFlags::phase()` selects preliminary or update. `expired_only()` is independent. |

Every flag type exposes `bits()`, `unknown_bits()` and `silent()`. Convert a
C integer with `From` for authentication, account and session, or `TryFrom`
for credentials and password. Dispatch requires exactly one operation or
phase. Missing or conflicting selectors yield `CRED_ERR` for credentials or
`SERVICE_ERR` for password, without a handler call.

Each method borrows a mutable `Context` and receives `Arguments` by value.
`Arguments::as_slice()` exposes only the counted `CStr` references, in order,
including duplicates, empty strings and non-UTF-8 bytes. Borrowed inputs last
one callback. The application owns the transaction. The context cannot be
cloned, sent or shared. Allow calls to repeat or arrive in any order.
For `E0521`, see how to
[keep a decision after the borrow ends](docs/troubleshooting.md#borrowed-data-escapes-the-callback).

The `Context` snapshot methods read each item afresh without prompting.
Each present value is an owned `CString` snapshot that preserves empty
strings and non-UTF-8 bytes.
`service()` returns `Error::InvalidOutput` for a null service. `cached_user()`,
`requesting_user()`, `remote_host()`, `tty()` and `x_display()` return `Ok(None)`
for a successful null lookup and `Ok(Some(value))` for a present item. Native
lookup failures yield `Error::Pam` or `Error::UnknownStatus` without reading
the output.

Treat these values as unverified input. `ctx.cached_user()` reads the target
account (`PAM_USER`). This development checkout adds
[`ctx.requesting_user()`](docs/compatibility.md#requesting-user-in-development),
which is absent from the v0.2.0 tag. Each call reads `PAM_RUSER` once,
even under `PAM_SILENT`.
The requester may be local or remote. A missing name leaves the requester
unknown. The lookup never falls back to the target account or grants access.

`remote_host()` reads `PAM_RHOST` without resolving names or deciding locality.
A missing host leaves the request's origin unknown. Some applications put
display names in `PAM_TTY`.
`tty()` preserves that text, and `x_display()` reads only `PAM_XDISPLAY`.
Neither substitutes the other field when its own item is missing.

The author decides what to return. `Status::try_from` accepts codes 0
through 31 and preserves other integers in `Error::UnknownStatus`.
`Status::code()` returns the recognized integer. Every explicit status
passes through unchanged, including `IGNORE` and `INCOMPLETE`. Pamlume
never retries. Stack controls determine the application result.

### Checking module exports

This checkout includes an optional checker that reads the dynamic symbol
table without loading the module. It needs Python 3.10 or later and GNU
`readelf` at `/usr/bin/readelf`. The v0.1.0 tag predates the checker,
the maintenance example and the group export test.

If you built the examples above with Cargo's default target directory,
run this command from the checkout root to check the session example.

```sh
python3 -B tests/check_exports.py target/debug/examples/libsession.so Session
```

To keep a standalone copy, start at the root of a
[verified development checkout](docs/choosing-a-revision.md#pin-a-development-commit)
containing this version of the checker. Use a fresh sibling directory.
The checker runs offline with the Python standard library and `readelf`.
Keep the [license texts](#license) with any copy you redistribute.

```sh
mkdir ../pam-tools &&
  cp tests/check_exports.py ../pam-tools/check_exports.py &&
  cmp tests/check_exports.py ../pam-tools/check_exports.py
```

Continue only if the copy matches. Run it from any project with the path
to its built module. For example, to inspect the session build above in
isolated mode, run this from the checkout root.

```sh
python3 -I -B ../pam-tools/check_exports.py target/debug/examples/libsession.so Session
```

The copy also accepts `--list` and `--compare` as shown below.

For your own uninstalled Linux `cdylib`, pass the path to the ELF `.so`
and list each group from `export_module!` once. The group names are
`Authentication`, `Account`, `Session` and `Password`. To check the maintenance
example, pass both groups as separate arguments.

```sh
python3 -B tests/check_exports.py target/debug/examples/libmaintenance.so Account Session
```

If the exports differ, the group check exits with status 1. Check the
[build path and group list](docs/troubleshooting.md#missing-file-or-unexpected-exports).

#### Listing one build

Use `--list MODULE` to
[inspect the original module](docs/migration.md#inspect-the-original-module)
before choosing groups. Try it offline from the root of this checkout
with Cargo's default Linux target. Use the default output directory or
set `CARGO_TARGET_DIR`. The `&&` skips inspection if the build fails.

```sh
cargo build --example maintenance --locked --offline &&
  python3 -B tests/check_exports.py --list \
    "${CARGO_TARGET_DIR:-target}/debug/examples/libmaintenance.so"
```

```text
Account (complete): pam_sm_acct_mgmt
Session (complete): pam_sm_open_session pam_sm_close_session
```

The checker lists only the names it found and omits absent groups.
A group is `complete` when every hook appears and `partial` when only
one hook of a pair appears. In either case, `--list` exits with status 0.

For `--list` and `--compare`, each build must export at least one of the
six hooks above as a global function with default visibility. Both modes
accept partial groups but reject duplicate names and unsupported
`pam_sm_*` exports, including unknown names, versioned symbols and weak
definitions. If inspection fails, `--list` exits with status 1 and
prints only a diagnostic on stderr. Status 2 means incorrect usage.

#### Comparing two builds

For a [migration](docs/migration.md#compare-the-exports), pass your two
uninstalled builds to `--compare`, baseline first and candidate second.
This offline example intentionally exits with status 1. The maintenance
example adds only `pam_sm_acct_mgmt` and removes nothing.

```sh
python3 -B tests/check_exports.py --compare \
  target/debug/examples/libsession.so target/debug/examples/libmaintenance.so
```

Exit status 0 means the names match in any order. Status 1 means the
candidate added or removed names, or inspection failed. Check stderr to
tell which happened. Status 2 means incorrect usage.

Check the ABI and behavior separately. Both examples export
`pam_sm_close_session`, yet the session example returns `SESSION_ERR`
and the maintenance example returns `IGNORE`.

In the [offline migration walkthrough](docs/migration-walkthrough.md),
you catch a changed `close_session` result even when all export names match.

#### Checking every group selection

CI builds all 15 nonempty group combinations in Rust editions 2021 and 2024.
It checks the exact `pam_sm_*` exports without loading the modules or running
callbacks. To repeat the check from the root of this checkout, use Python
3.10 or later, GNU `readelf` at `/usr/bin/readelf`, `rustc` 1.88.0 or later
on `PATH` and the Linux-PAM development files.

```sh
python3 -B -m unittest discover -s tests -p 'test_group_exports.py'
```

In both editions, the command also builds a `Session` module that
[imports Pamlume as `renamed`](docs/troubleshooting.md#unresolved-import-after-renaming-pamlume).
Without loading the module, it checks that the only `pam_sm_*` exports
are `pam_sm_open_session` and `pam_sm_close_session`.

The same command checks that the build rejects two `export_module!` calls
in one `cdylib`, even when they share no groups. It covers calls in the
same scope and in sibling Rust modules.

## Acquiring a username

Use `ctx.cached_user()` to inspect the cached target account. To request
the target username, call `ctx.acquire_user(prompt)`. It returns
`Result<UserAcquisition, Error>`.

- `Name(CString)` is an owned snapshot, even for empty or non-UTF-8 names.
  Other modules can change the name later. Re-read it when needed and
  verify identity separately.
- `Silent` means the callback had `PAM_SILENT` and no name was cached.
  Pamlume checks the original callback flags and uses only `cached_user()`
  under silence. A lookup failure remains an error.
- `Pending` means `pam_get_user` returned `PAM_CONV_AGAIN`. A module that
  can resume may return `Status::INCOMPLETE` before doing anything it
  cannot repeat. See the compile-checked example on `Context::acquire_user`.

Without `PAM_SILENT`, each request calls `pam_get_user` once. Linux-PAM uses
the cached name if present. Otherwise it may prompt the application. It
caches the reply on success. On a later request, Linux-PAM 1.7.3 can return
an earlier conversation error without prompting again.

`Some(&CStr)` supplies a literal prompt, including percent signs or an empty
string. `None` lets Linux-PAM choose `PAM_USER_PROMPT` or its default.
Cancellation reported as `PAM_CONV_ERR`, `PAM_ABORT`, `PAM_BUF_ERR` and
even a raw `PAM_INCOMPLETE` remain `Error::Pam` values. Unknown codes yield
`Error::UnknownStatus`. Success with a null username yields `Error::InvalidOutput`.

If a resumable operation returns `PAM_INCOMPLETE`, the application waits
for input and calls the same operation with the same handle and flags.
The module must use the same prompt on re-entry. A changed prompt can
cause `PAM_ABORT`. The conversation can run twice for one visible prompt:
the application keeps the input request per transaction and supplies its
reply on the second call. To abandon the request, end the transaction.
Check resumption support for the particular operation and application.

## Current authentication token

Only `Authentication::authenticate` can use these four `Context` methods.
Calls from `set_credentials`, account, session or either password phase
return `TokenError::WrongCallback` before contacting PAM or invoking a
reader. Dispatch checks the entry point independently of the flags.

- `with_cached_token(read)` never prompts. A missing `PAM_AUTHTOK` yields
  `Ok(None)`. A present token, even an empty one, yields `Ok(Some(result))`.
- `acquire_token(prompt, read)` returns `TokenAcquisition::Available(result)`
  on success. With `PAM_SILENT` it checks only the cache and returns
  `TokenAcquisition::Silent` on a miss. Otherwise it calls `pam_get_authtok`
  once. Linux-PAM can reuse the token or prompt with echo off. `Some(&CStr)`
  supplies literal bytes and `None` selects the native prompt. The module
  option `use_first_pass` requires a cached token.
- `set_token(value)` passes a borrowed `&CStr` to PAM to copy. An empty
  string sets an empty token. A failed replacement can overwrite the old
  value before PAM has allocated the new one.
- `clear_token()` explicitly passes null to remove the token. Pamlume
  never clears it automatically. Linux-PAM controls its lifetime across
  operations and may share it with subsequent modules in the stack.

Both reads call `read` exactly once for a present token. The `AuthToken`
view and its `expose_bytes()` slice last only within the reader. Bytes
exclude the terminator and need not be UTF-8. Pamlume makes no owned copy.
Keep the bytes out of messages, logs, panic payloads and transaction data.
Callers can copy the slice and must protect and dispose of any copies and
their own assignment inputs. There is no rollback or erasure guarantee.

`TokenError::Access` preserves `Error::Pam` or `Error::UnknownStatus`.
Success with a null result from `pam_get_authtok` yields
`TokenError::Access(Error::InvalidOutput)`.
Linux-PAM 1.7.3 reports `PAM_AUTH_ERR` for a `use_first_pass` miss and can
map both cancellation and `PAM_CONV_AGAIN` to `PAM_AUTHTOK_ERR`. That code
cannot distinguish the cause or establish pending input. No retry follows.
The module author decides how to verify identity, apply the null-token
restriction and handle repeated attempts. Token availability grants no access.

## Password changes

Only `Password::change_token` can obtain password access. The callback
returns `Status`, so handle the result of `ctx.password()` explicitly.
The [password example](examples/password.rs) starts with:

    let Ok(mut access) = ctx.password() else {
        return Status::SERVICE_ERR;
    };

Dispatch selects the phase from validated native flags.
Constructing your own `PasswordFlags`
cannot change it. Other callbacks get `TokenError::WrongCallback`.

| Method | Preliminary | Update |
|---|---|---|
| `with_cached_old(read)` | Read | Read |
| `acquire_old(prompt, read)` | Acquire | Reject |
| `with_cached_new(read)` | Reject | Read |
| `acquire_new(prompt, read)` | Reject | Acquire |

A rejection returns `PasswordError::WrongPhase` before any native or reader
call. Passive reads return `Ok(None)` for a missing item. Each acquisition
uses `pam_get_authtok` once unless `PAM_SILENT` restricts it to the cache.
A silent miss returns `TokenAcquisition::Silent`. Otherwise an available
value, even an empty one, goes to the reader once. `OldPassword` borrows
`PAM_OLDAUTHTOK` and `NewPassword` borrows `PAM_AUTHTOK`. Protect both
byte slices as described for `AuthToken`.

Linux-PAM 1.7.3 accepts a literal prompt or its own default for `None`.
It can ask twice for an uncached replacement, then return `PAM_TRY_AGAIN`
for a mismatch. A cache hit may skip both prompts. **Availability proves
neither confirmation nor an account update.** A `use_first_pass` miss
returns `PAM_AUTH_ERR` for the old password and `PAM_AUTHTOK_ERR` for the
new one. `use_authtok` requires a cached replacement. `PasswordError::Access`
preserves the helper result, including `PAM_AUTHTOK_ERR` after cancellation
or `PAM_CONV_AGAIN`. Do not infer pending input. Modules decide whether
they can safely resume an explicit `PAM_INCOMPLETE` on the same transaction
with identical flags. Pamlume never retries or changes an account.

## Sending display-only messages

`ctx.info(message)` submits `PAM_TEXT_INFO` and `ctx.error(message)` submits
`PAM_ERROR_MSG` to the application's conversation. Both borrow a `&CStr`
and return `Result<MessageOutcome, Error>`. Percent signs are literal data.
Pamlume preserves empty and non-UTF-8 messages and adds no length cutoff.
Keep secrets out of messages. Neither method requests input or provides a
logging API. Linux-PAM 1.7.3 can log generic conversation failures to syslog.

- `Silent`: the current callback has `PAM_SILENT`. The method skips libpam.
- `Accepted`: the conversation returned `PAM_SUCCESS`. The application
  decides whether to show the message. The module still decides its status.
- `Pending`: the conversation returned `PAM_CONV_AGAIN`. If the operation
  supports resumption, the module can explicitly return `Status::INCOMPLETE`.
  The application keeps its state and resumes the same operation on the
  same handle with the same flags when ready. Submit the same style and bytes
  on re-entry. The application must prevent duplicate display if needed.

Each non-silent request calls `pam_prompt` once. Pamlume does not retry or
deduplicate. All other recognized results, including cancellation reported
as `PAM_CONV_ERR`, `PAM_BUF_ERR`, `PAM_ABORT` and raw `PAM_INCOMPLETE`,
remain `Error::Pam`. Unknown codes yield `Error::UnknownStatus`.

## Logging a warning

Use `ctx.warning(c"Helper unavailable")` for a warning at `LOG_WARNING`.
On a [development pin with diagnostic levels](docs/module-diagnostics.md),
use `ctx.log_diagnostic(pamlume::DiagnosticLevel::Error, c"Invalid rule")`
to report an error. Choose `Info` for a routine event or `Warning` for
the same behavior as `ctx.warning(message)`.

Both methods borrow a `&CStr` and call `pam_syslog` once, even under
`PAM_SILENT`. They skip the application conversation and return `()`.
Linux-PAM reports no delivery status. The module still chooses its
callback result.

The fixed `%s` format keeps percent signs literal. Use only short, trusted
messages. Exclude identities, secrets, untrusted text and line breaks.
Pamlume cannot control log routing or retention.

## Named PAM environment variables

These `Context` methods operate on the current PAM transaction only. They
never consult or change the process environment or call the conversation.
`PAM_SILENT` leaves their behavior unchanged.

- `ctx.env_var(name)` returns `Ok(Some(snapshot))` for a present value,
  even an empty one. The owned `CString` keeps its bytes across replacement
  and removal. `Ok(None)` means Linux-PAM returned null. A failed lookup
  can look the same as a missing name.
- `ctx.set_env(name, value)` adds or replaces a value. `c""` sets an empty
  value. Spaces, `=` and non-UTF-8 bytes in the value survive unchanged.
  A failed replacement can lose the old value.
- `ctx.remove_env(name)` deletes the entry. Removing a missing name returns
  `Err(EnvError::Native(Error::Pam(Status::BAD_ITEM)))` on Linux-PAM 1.7.3.

Pass names and values as `&CStr`. An empty name or one containing `=` yields
`EnvError::InvalidName`. Pamlume limits the bare name or full `name=value`
to `c_int::MAX` bytes including NUL. Exceeding that limit or failing to
reserve the assignment buffer yields `EnvError::Buffer`. Native write
failures use `EnvError::Native` with `Error::Pam` or `Error::UnknownStatus`.

Treat reads as untrusted. Choose trusted names and ordinary, non-secret
values: later modules and child programs may receive them. Linux-PAM may
log names in diagnostics, for example when removing a missing entry.
See the compile-checked example on `Context::set_env`.

## Private module data

`Context::set_data` and `Context::with_data` are **unsafe**. Use them only
in a controlled integration that can prove the following for the whole
transaction. Otherwise leave module data alone. PAM exposes an untyped
pointer to other modules. A distinctive name, a Rust type parameter or a
check inside unknown memory cannot establish its origin.

- Control every reader and writer of the private `&CStr` name from handle
  creation through `pam_end`. Exclude foreign readers and writers, including
  interposers.
  Only `set_data` from this build may register the exact non-secret
  `T: Send + Sync + 'static`. Verify the same type, ABI, allocator and live
  allocation across callbacks, including the provenance of returned pointers.
- Audit every transport intermediary. It must preserve the exact pointer,
  status, ownership and exactly-once cleanup semantics. It must never inspect,
  dereference, retain or substitute the object. An ordinary caller cannot
  infer these properties from the API.
- Verify that native failure leaves the candidate exclusively with the
  caller and success arranges exactly one matching cleanup. Keep the module,
  allocator, matching destructor and all dependencies continuously resident
  from before the first typed access, even an expected lookup miss, until
  final cleanup returns. Never reload handlers.
- Keep the name and argument storage independent of replaced data. Exclude
  concurrent or recursive use of the handle, even from `read`, destructors
  or panic hooks. Allow no other access during replacement or cleanup.
  Keep the handle on one thread or prove a synchronized, valid handoff.
  Never use it, even for cleanup, in the child of a multithreaded fork
  before exec.

`set_data(name, value)` consumes a non-secret value. On failure it drops the
candidate locally. On success Linux-PAM calls the old cleanup during
replacement and the remaining cleanup at transaction end. Use quiet
destructors that can run on the cleanup thread without calling PAM on the
handle or depending on cleanup order across keys. `PAM_DATA_SILENT` still
runs the destructor. There is no secret erasure.

`with_data(name, read)` calls `read` once with a shared reference and returns
`Ok(Some(result))`. The borrow ends in the closure. Only `PAM_NO_MODULE_DATA`
(18) yields `Ok(None)`. Success with null yields `Error::InvalidOutput`.
Other native failures on either method yield `Error::Pam` or
`Error::UnknownStatus`. A failed lookup never reads the output slot.

**Keep the service fixed** from handle creation through `pam_end`. Check the
service and current user on every callback. Reject stale or uncertain identity
before any effects, start a new attempt explicitly and enforce single use
where required. Pamlume never retries or resets data on identity changes.

### Final dispatch only

The sole exception to fixed service requires all the safeguards above and
the following proof from the application and every handler. Pamlume provides
no service setter, global registry or automatic pinning.

1. Use only one of the four exact Runtime PAM and Runtime glibc pairs in
   the [v0.1.0 table](docs/support.md#v010).
   Verify the loaded module's identity and ELF `DF_1_NODELETE` flag. Prove
   residency for the entire interval above independently of PAM's handler
   references, including every dependency.
2. Keep the handle on one thread from creation through `pam_end`, without
   transfer or re-entry. No child may ever access or clean the handle.
   Any helper, including one launched after a lookup miss, must finish
   before the first registration attempt. From that attempt, even if it
   fails, until `pam_end` returns, never fork or spawn a process.
3. Allow at most one attempt to assign `PAM_SERVICE` per handle, only after
   successful registration and inside the already selected final dispatch.
   Finish the attempt before the consuming callback begins and before
   creating any subsequent Rust `Context`. No context, borrow or alias to
   items or data may span the attempt. Use independent assignment storage.
4. Treat the assignment attempt as terminal for the datum, even on failure
   or an identical label.
   Inspect cached identity and existing state only to discard the state.
   Consume it for discard or leave it for quiet cleanup.
   Neither the old state nor the prior identity may justify a grant,
   transfer or other effect, even on a match. No fresh query, conversation,
   registration or replacement is allowed, even on a miss.
5. Unrelated handlers may return independent statuses within that dispatch.
   Finish only that dispatch. The application calls `pam_end` directly on
   every outcome, including error or pending input. No new dispatch, session
   close, refresh, retry, resumption or service restoration is allowed.

Neither label equality nor the ELF flag establishes these conditions. See
the [initial loader and cleanup evidence](docs/evidence.md#2026-12-21-module-residency-and-final-dispatch)
and the [cross-distro module residency evidence](docs/evidence.md#2026-12-21-cross-distro-module-residency).

## Native safety and failure limits

Reserve the selected `pam_sm_*` names and `pamlume_module_registration`
across the final binary and its dependencies. The macro rejects duplicate
registrations. The generated entry points and hidden dispatch helpers require
a live, exclusively used handle, with no recursion or concurrent use of that
handle. Independent handles may run on separate threads. For a positive
count, supply an aligned, readable array of that many initialized pointers
in one allocation. Each string must be readable and NUL-terminated. Keep
argument storage stable until return, independent of tokens, PAM environment
entries and module data the callback may replace or remove. Zero permits a
null vector. Invoke the entry matching the native operation. Keep prompts,
assignment inputs and conversation storage independent of replaced items.
Keep each PAM-owned token string readable and unchanged through the reader,
including unwinding. Exclude re-entry from readers, destructors and panic hooks.

Keep the active `PAM_CONV` item, its callback and its data valid through
`pam_end`. Never retain or change borrowed messages, re-enter the handle
or unwind through C. On success return a `free`-compatible array with one
response per message and zero response codes. Each input requires a string.
`Context::converse` requires null display slots. For `Context::info` and
`Context::error`, Linux-PAM frees any returned display string. All strings
must be separate writable, NUL-terminated, `free`-compatible allocations.
Pamlume releases the successful string from `Context::prompt` and the
complete successful array and strings from `Context::converse`. See the
[ownership contract](docs/ownership.md).
If the conversation fails or remains pending, including when a display-only
message yields `PAM_CONV_AGAIN`,
clean up any partial response and return no response array.

Before decoding flags, dispatch rejects a null handle, negative count,
invalid extent, missing or misaligned positive-count vector or null element
with `SERVICE_ERR` and zero handler calls. These checks cannot validate
arbitrary memory. An ordinary Rust unwind during conversion, handling or
local cleanup maps to `SYSTEM_ERR`. The separate module data cleanup
callback catches ordinary unwinds but has no return status and cannot undo
replacement. The host's panic hook may run. In either path, if destroying
a caught payload panics, the guard catches that unwind and leaks the second
payload. Side effects survive. Recovery excludes invalid pointers, foreign
exceptions, allocation aborts, aborting builds and panics during unwinding.

`Context::info` and `Context::error` request display of one message.
`Context::prompt` requests one reply with echo on or off.
`Context::converse` accepts 1–32 text messages per call, each at most 512
bytes including the terminating NUL. The API excludes binary messages,
non-Linux PAM layouts, explicit password setters and split verification, safe typed
data lookup, environment enumeration and general-purpose application bindings.
The consumer controls authentication, fallback and lockout policy.
Try the [batch conversation example](docs/testing.md#batch-conversations)
to test a form with visible and hidden inputs offline.
See [SECURITY.md](SECURITY.md),
[docs/provenance.md](docs/provenance.md) and the
[evidence and limitations](docs/evidence.md) for platform details and
remaining boundaries.

## Reproducing the checks

The crate uses Rust 2021, requires Rust 1.88.0 or later and has no Rust
dependencies. Use an unprivileged x86-64 Arch Linux glibc test environment
with Git, rustup, Rust 1.88.0 and stable (tested with 1.100.1), Cargo,
rustfmt and Clippy. The runner uses `$HOME/.cargo/bin/rustup` to locate
installed tools and disables automatic installation.
Use the standard profiles and no extra build flags.
Run native checks (`direct`, `stack` or `all`) only in a disposable VM.
The [pinned native packages](docs/evidence.md#native-test-prerequisites)
include **test-only libmd**. The native runner needs working unprivileged
user namespaces and Bubblewrap. If any prerequisite fails, stop that lane.
Never run the driver or load a fixture directly.

In the disposable offline Arch guest, run this block once per toolchain.
Set `T` to `1.88.0` or `stable` before each run. Install 1.88.0 in the
default Rustup home. If stable has a separate home, set `stable_home` to
its absolute path. The runner unit tests use the presence of `RUSTUP_HOME`
to select stable, even when the two compilers share a directory.

```sh
(
set -eu
case "$T" in
    1.88.0) unset RUSTUP_HOME ;;
    stable) export RUSTUP_HOME="${stable_home:-$HOME/.rustup}" ;;
    *) exit 2 ;;
esac
rustc +"$T" -vV
cargo +"$T" fmt --all -- --check
rustfmt +"$T" --edition 2021 --check tests/consumers/*.rs
rustfmt +"$T" --edition 2024 --check tests/consumers/*.rs
cargo +"$T" clippy --all-targets --locked --offline -- -D warnings -D missing_docs
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo +"$T" doc --no-deps --locked --offline
cargo +"$T" test --locked --offline
cargo +"$T" test --release --locked --offline
python3 -B -m unittest discover -s tests -p 'test_runner.py'
python3 -B tests/run.py all --toolchain "$T" --profile debug
python3 -B tests/run.py all --toolchain "$T" --profile release
)
```

`all` runs `compile`, `direct` and `stack`. Each also accepts the same
options separately. Run the [client checks](docs/client-consumer.md#reproducing-the-checks)
separately in the pinned Arch guest. Keep successful output outside Git
with the tested revision. A partial log or dirty checkout cannot certify
a clean revision.
The runner builds temporary consumers in editions 2021 and 2024, including
all 15 nonempty group sets, each standalone example and a renamed
dependency. It removes the temporary projects when it exits.
It gives each project a fresh Cargo home, ignores inherited compiler,
profile, target and header overrides, and rejects Cargo config files in
the generated project's directory or any parent. Choose a scratch directory
without such configuration. System build tools are resolved in `/usr/bin`.

## Contributing

[Find a first issue and open a pull request](CONTRIBUTING.md).

## License

Use this revision under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
The [earlier tags](docs/provenance.md#license-and-dependencies) retain
their original terms.

Unless you explicitly state otherwise, any contribution you intentionally
submit for inclusion in Pamlume, as defined in the Apache License, Version 2.0,
will be dual-licensed as above, without additional terms or conditions.
