# Test a multi-group PAM module offline

Test how the [maintenance example](../examples/maintenance.rs) checks
accounts, opens sessions and closes them. Run the commands from the root
of a current Pamlume checkout. The v0.1.0 tag predates this example.

Use an unprivileged shell on Linux with Rust 1.88.0 or later, Cargo, a C
linker and runtime, and Linux-PAM development files including `libpam.so`.
Do not install or load the example, change PAM policy or use credentials.

## Predict the result for a repeated argument

`export_module!(Maintenance: Account, Session)` registers two groups.
`Account` supplies `check_account`. `Session` supplies `open_session` and
`close_session`. Each method passes its operation and argument slice to
the same Rust function, `policy`.

Trace `policy` with `[c"maintenance", c"maintenance"]`. Which operations
reach the argument check? Run the test that covers this case. Plain
`cargo test` builds this example but skips its tests, so name it with
`--example maintenance`.

```sh
cargo test --example maintenance --locked --offline -- \
  --exact tests::malformed_arguments_fail_only_on_check_and_open
```

Expect `1 passed` and `2 filtered out`. If you see `running 0 tests` and
`3 filtered out`, the command can still report success. List the names
and retry with the full name after `--exact`, including `tests::`.

```sh
cargo test --example maintenance --locked --offline -- --list
```

Both check and open reject the duplicate with `SERVICE_ERR`. Close always
defers with `IGNORE` before inspecting the arguments because the module has
no session resources to release. Stack controls determine the final result.

## Check all three tests

Compare the assertions in the example with these expected `Status` values.
An empty argument (`c""`) differs from an empty list. The malformed input
test also covers an unknown word, a non-UTF-8 byte (`c"\xff"`) and an extra
argument after `maintenance`.

| Argument list | `check_account` | `open_session` | `close_session` |
| --- | --- | --- | --- |
| No arguments | `IGNORE` | `IGNORE` | `IGNORE` |
| Only `maintenance` | `PERM_DENIED` | `SESSION_ERR` | `IGNORE` |
| Any other list | `SERVICE_ERR` | `SERVICE_ERR` | `IGNORE` |

```sh
cargo test --example maintenance --locked --offline
```

Expect `3 passed` and `0 filtered out`. The tests call `policy` directly
with synthetic arguments. They never create a PAM handle, invoke the
exported hooks or verify the order in which PAM calls them.

In your own module, pass the operation explicitly so you can test each
decision in isolation. If your module acquires session resources, test
what close must do with them even when the arguments are malformed.
