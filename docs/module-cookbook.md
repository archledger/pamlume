# Module cookbook

Pick a [module callback](../src/module.rs), predict the
[`Status`](../src/status.rs) it returns and check it against the Rust tests.

- [Handle an unavailable verifier](#handle-an-unavailable-verifier)
- [Restrict a cached account without prompting](#restrict-a-cached-account-without-prompting)
- [Block new sessions during maintenance](#block-new-sessions-during-maintenance)
- [Decide what to do on session close](#decide-what-to-do-on-session-close)
- [Replay pending input](#replay-pending-input)

Run the commands offline from the root of this development checkout as
an unprivileged user on Linux. You'll need Rust 1.88 or later, Cargo, a C
linker and runtime, and Linux-PAM development files including `libpam.so`.
Try changes in a local copy with synthetic inputs only. Never install
or load the examples, supply credentials or change PAM policy.

The tests call the decision functions directly without a PAM handle.
`IGNORE` means the module defers. It never grants access on its own.
[Linux-PAM stack controls](https://man7.org/linux/man-pages/man5/pam.d.5.html)
determine how the results combine. Name each example with `--example`
to run its tests. If you see zero tests, check your revision and the
exact test name even if Cargo exits successfully.

For a rule that uses both the target and the requester, see how to
[test your module’s private policy offline](testing.md#test-cached-target-and-requester-values).

## Handle an unavailable verifier

The [authentication example and tests](../examples/authentication.rs)
simulate a verifier that needs interaction but is offline.
`Authentication::authenticate` passes `flags.silent()` to
`authentication_status`. Linux-PAM's
[`PAM_SILENT`](https://man7.org/linux/man-pages/man3/pam_sm_authenticate.3.html)
asks the module to suppress messages. The example chooses which failure
to report. For [credential operations](https://man7.org/linux/man-pages/man3/pam_sm_setcred.3.html),
`set_credentials` passes the `CredentialOperation` from `flags.operation()`
to `credential_status`.

| Callback | Input | Result |
| --- | --- | --- |
| `authenticate` | Silent | `AUTH_ERR` |
| `authenticate` | Otherwise | `AUTHINFO_UNAVAIL` |
| `set_credentials` | `Delete` | `IGNORE` |
| `set_credentials` | `Establish`, `Reinitialize` or `Refresh` | `CRED_UNAVAIL` |

```sh
cargo test --example authentication --locked --offline
```

Expect `2 passed`. To model an offline verifier that needs no interaction,
expect `AUTHINFO_UNAVAIL` in both modes. Change the silent test case first,
then the rule. The credential test should still pass unchanged.

## Restrict a cached account without prompting

In the [account example and tests](../examples/account.rs),
`Account::check_account` passes `ctx.cached_user()` to `account_status`.
This reads the current
[`PAM_USER`](https://www.man7.org/linux/man-pages/man3/pam_get_item.3.html)
without asking for a missing name. A non-silent `acquire_user` call could
[prompt the application](https://man7.org/linux/man-pages/man3/pam_get_user.3.html).

| Cached lookup | Result |
| --- | --- |
| Exact byte match for `c"demo-suspended"` | `PERM_DENIED` |
| Any other present name, even `c""` or `c"\xff"` | `IGNORE` |
| Missing name (`Ok(None)`) | `USER_UNKNOWN` |
| Lookup error (`Err(_)`) | `SERVICE_ERR` |

```sh
cargo test --example account --locked --offline
```

Expect `3 passed`. The tests also check that `c"Demo-suspended"` and
`c"demo-suspended2"` defer. To restrict a second synthetic name, compare
the `CStr` bytes directly. Test that `c"demo-held"` gets `PERM_DENIED`
after you add it and that `c"demo-held2"` still gets `IGNORE`.

## Block new sessions during maintenance

The [maintenance example and tests](../examples/maintenance.rs) use
a single argument to signal the window. Each callback passes its own
operation and `args.as_slice()` to `policy`. No clock or prior account
check is necessary.

| Arguments | `check_account` | `open_session` | `close_session` |
| --- | --- | --- | --- |
| None | `IGNORE` | `IGNORE` | `IGNORE` |
| Only `c"maintenance"` | `PERM_DENIED` | `SESSION_ERR` | `IGNORE` |
| Any other list | `SERVICE_ERR` | `SERVICE_ERR` | `IGNORE` |

```sh
cargo test --example maintenance --locked --offline
```

Expect `3 passed`. One empty argument counts as malformed, as do unknown
words, non-UTF-8 bytes, extra arguments and duplicates. To add `c"paused"`
as an alias, test that it gives the same three results as `c"maintenance"`
alone. Keep rejecting a list containing both on check and open. The
[multi-group walkthrough](multi-group-testing.md) traces a duplicate
through all three callbacks.

## Decide what to do on session close

Use the [session starter's `decide` function and tests](../starter/src/lib.rs)
when you only need `Session`. With `maintenance` alone, it rejects open
and defers on close. The [multi-group example](#block-new-sessions-during-maintenance)
adds an account check to the same session rule. Both defer on every
close because neither owns session resources. The
[outage example](../examples/session.rs) deliberately returns `SESSION_ERR`
for both open and close, regardless of arguments.

Check close during maintenance without creating a starter project.

```sh
cargo test --example maintenance --locked --offline -- \
  --exact tests::maintenance_denies_access_but_leaves_close_alone
```

Expect `1 passed` and `2 filtered out`. This test calls the maintenance
helper with the same argument for open and close. Open fails with
`SESSION_ERR` and close still returns `IGNORE`.

If open acquires a resource, plan how
[`Session::close_session`](https://man7.org/linux/man-pages/man3/pam_sm_close_session.3.html)
will release it even with malformed arguments. In your own tests, use a
fake resource and count releases. Check for one release across two closes
and zero when open acquired nothing. The [starter guide](../starter/README.md)
explains how to work in a standalone project.

## Replay pending input

The [scripted test](../tests/interaction.rs) calls a
[decision function](../tests/consumers/decision.rs) that requests a name.

```sh
cargo test --test interaction --locked --offline -- \
  --exact deferral_is_explicit_and_transactions_are_independent
```

Check that the named test reports `ok` and the summary shows `1 passed`.
The first script yields `Pending`
and the function returns `INCOMPLETE`. A different script returns a
conversation error (`CONV_ERR`). The first script still has only one call.
The test explicitly calls the function again with the same prompt. Even
the expected name gives `PERM_DENIED`. See [scripted policy tests](testing.md)
for how to check call counts and when a request can safely resume.

For a single session-label prompt, [replay the request and its
byte reader](testing.md#test-prompt-and-password-decisions) with synthetic input.

For a multi-prompt form, [replay the full batch](testing.md#batch-conversations)
and check which reply slots the resumed request reads.
