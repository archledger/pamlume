# Migrate a service module to Pamlume v0.1.0

Already on v0.1.0? See [how to evaluate the preview](#upgrade-and-roll-back).
The port below targets v0.1.0, the stable release and rollback point.
Save your current consumer revision, exact dependency pin, lockfile and
known-good artifact. Use the [verified Git pin and offline build](getting-started.md)
with Rust 1.88.0 or stable, consumer edition 2021 or 2024, Linux-PAM and
the system C runtime. Check the [platform limits](support.md#v010),
[caller obligations](../SECURITY.md) and GPL-3.0-or-later terms.

## Inspect the original module

You can use the [export checker](../README.md#listing-one-build) from
a current Pamlume checkout while keeping your consumer pinned to v0.1.0.
The v0.1.0 tag predates the checker. From the checkout root, pass the
path to your original uninstalled Linux build.

```sh
python3 -B tests/check_exports.py --list ./before/libmodule.so
```

For example, `Authentication (partial): pam_sm_setcred` means the
original exports `pam_sm_setcred` without `pam_sm_authenticate`.
Registering `Authentication` in Pamlume would add `pam_sm_authenticate`.
Before selecting that group, decide whether the stack can accept the
new hook and what it should return.

Export names alone cannot tell you which hooks the stack calls or
verify their ABI or behavior. For each hook the stack calls, including
those supplied by defaults, record expected statuses, prompts, side
effects and fallback behavior before porting.

## Replace the hooks

These mappings refer to the published traits. Check the exact source if
you use a fork. In each binding the default applies to a provided method
left unimplemented.

- [pamsm 0.5.5 `PamServiceModule`](https://docs.rs/pamsm/0.5.5/pamsm/trait.PamServiceModule.html)
  returns `SERVICE_ERR`.
- [pam-bindings 0.4.0 `PamHooks`](https://docs.rs/pam-bindings/0.4.0/pam/module/trait.PamHooks.html)
  returns `PAM_IGNORE`.
- [Nonstick 0.1.2](https://docs.rs/nonstick/0.1.2/nonstick/module/trait.PamModule.html)
  and [Nonstick2 0.1.5](https://docs.rs/nonstick2/0.1.5/nonstick2/module/trait.PamModule.html)
  use `ErrorCode::Ignore` in `PamModule`.

| PamServiceModule | PamHooks | PamModule | Pamlume |
| --- | --- | --- | --- |
| `authenticate` | `sm_authenticate` | `authenticate` | `Authentication::authenticate` |
| `setcred` | `sm_setcred` | `set_credentials` | `Authentication::set_credentials` |
| `acct_mgmt` | `acct_mgmt` | `account_management` | `Account::check_account` |
| `open_session` | `sm_open_session` | `open_session` | `Session::open_session` |
| `close_session` | `sm_close_session` | `close_session` | `Session::close_session` |
| `chauthtok` | `sm_chauthtok` | `change_authtok` | `Password::change_token` |

Implement every method of every chosen group, including both session and
both authentication callbacks if you choose those groups. Replace the
previous registration macro with one invocation such as
`pamlume::export_module!(MyModule: Authentication, Account);`.
Unselected groups have **no symbols**. If the stack needs a hook that
previously relied on a default, return an explicit `Status::SERVICE_ERR`
or `Status::IGNORE` to preserve that decision. Verify the actual stack
result. Missing symbols and ignored results can behave differently.

Use this checkout's maintenance example to
[practice preserving the `PAM_IGNORE` result](migration-walkthrough.md)
that `PamHooks::sm_close_session` returns by default.

## Compare the exports

From the same checkout,
[compare your uninstalled builds](../README.md#comparing-two-builds).
Pass the original module (baseline) first and the port (candidate) second.

```sh
python3 -B tests/check_exports.py --compare ./before/libmodule.so ./after/libmodule.so
```

Status 0 means only that the names match. Verify the ABI and test each
hook's behavior separately. For status 1, read stderr. Resolve any
inspection error or review each hook the candidate adds or removes,
including hooks that previously used defaults. The checker accepts partial
groups but rejects empty sets, duplicates and unsupported PAM exports.
Status 2 means incorrect usage.

## Check the behavior

- Pass `&mut Context`, the operation's flag type and `Arguments` in that
  order. Replace string parsing with `args.as_slice()` and compare
  `CStr` bytes. Preserve empty, duplicate and non-UTF-8 arguments. Keep
  borrowed inputs inside the callback. Recheck identity on each call.
  A retrieved name or token never establishes identity.
- Respect `silent()`. Under `PAM_SILENT`, `acquire_user` and
  `acquire_token` check only the cache, `info` and `error` skip display,
  and `warning` still logs. Distinguish silence, absence, pending input
  and errors. There is no automatic retry. Never log sensitive data.
- Check credential operations and both password phases. In v0.1.0, current token
  access is limited to `authenticate`. Old and password-change tokens,
  general conversation, environment enumeration and application bindings
  are unavailable. Stop the port if it relies on a missing facility.
- Ordinary handler unwinds become `Status::SYSTEM_ERR`. Data cleanup
  catches ordinary unwinds without returning a status. Panic hooks may
  run and side effects survive. Invalid memory, foreign exceptions,
  aborts and double panics during unwinding are outside recovery.
- Avoid transaction data unless you can prove the
  [unsafe storage contract](../README.md#private-module-data), including
  exclusive key control, type and pointer provenance, exactly-once
  cleanup and continuous code and dependency residency. Keep the service
  fixed. A key name alone cannot make lookup safe.

## Upgrade and roll back

The [v0.2.0 developer preview](https://github.com/archledger/pamlume/releases/tag/v0.2.0)
is for synthetic tests only. Do not install it or use it for login.
Both tags use GPL-3.0-or-later. For MIT or Apache-2.0,
[pin a development commit](choosing-a-revision.md#pin-a-development-commit).
Keep your v0.1.0
source, manifest, lockfile, test helpers, clean Cargo cache and built
module together. Work in a separate copy.

### Review your v0.1.0 callbacks

The [four service traits](compatibility.md#what-carries-over-from-v010),
six callback signatures and `export_module!` syntax carry over. Keep
every method of each selected group. Default features are unchanged.
Leave the [experimental client](client-consumer.md) off. Rust 1.88.0
remains the minimum.

- Check extension traits for `prompt`, `converse` or `password`. New
  inherent methods on `Context` can shadow them. Call your trait
  explicitly, as in [`NamePrompt::prompt(ctx)`](../tests/compatibility.rs).
- Keep context and argument borrows inside the callback. Read reply and
  token bytes only inside their readers. Preserve empty and non-UTF-8
  input and distinguish an empty value from a missing one.
- Before using `converse`, check the application's [reply contract](ownership.md#trusted-application-contract).
  On success it must supply one slot per message, with non-null strings
  for inputs and nulls for display messages. On failure or pending input
  it must free partial results and return no response. Resume pending
  input only when safe, repeating the whole batch in order on the same
  handle with the same flags.
- Use [`Context::password`](../README.md#password-changes) only in
  `Password::change_token`. Acquire the old password in the preliminary
  phase and the new one in the update phase. Existing authentication
  token methods still require `authenticate`.

### Rebuild and compare

1. For the preview, verify the signed v0.2.0 tag and
   [its signed commit](releasing.md#freeze-the-inputs),
   `980f2d0354d0a08b9a28063fa705fd0a08d98067`. In the
   [consumer manifest](getting-started.md#create-the-consumer), keep
   `git = "https://github.com/archledger/pamlume"` and set `rev` to the
   full verified commit. Use the Git pin alone because a `version = "0.1"`
   constraint would reject `0.2.0`.
2. Run `cargo fetch` online. Check that Pamlume's entry in the consumer's
   `Cargo.lock` says `0.2.0` and repeats that commit after both `?rev=`
   and `#`. Review the diff and commit the manifest and lockfile together.
3. Take examples and helpers such as [`tests/support/script.rs`](https://github.com/archledger/pamlume/blob/980f2d0354d0a08b9a28063fa705fd0a08d98067/tests/support/script.rs)
   from that same commit. Rebuild with `cargo build --release --locked --offline`
   and [compare the exports](#compare-the-exports) against v0.1.0.
   Check the ABI separately.
4. Repeat your [synthetic tests](testing.md) with `--locked --offline`.
   Compare statuses and side effects for silent, pending, cancelled and
   repeated calls. Keep native comparisons in disposable offline guests
   with private policies.

If a check fails, restore the saved source, helpers, manifest and matching
lockfile together. Rebuild with the saved cache and prior toolchain using
`--locked --offline`. Repeat the export and policy checks against the
known-good build.
