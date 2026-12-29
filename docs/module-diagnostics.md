# Severity levels for module diagnostics

Use [`Context::log_diagnostic`](../src/context.rs) for a message to the
system log. To send a message to the application instead, use
`Context::info` or `Context::error`. Those methods use the conversation
and suppress display under `PAM_SILENT`.

[Pin a development commit](choosing-a-revision.md#pin-a-development-commit)
containing `pamlume::DiagnosticLevel`. The v0.2.0 tag has only
`Context::warning`. The new API requires no feature flags.

```rust
use pamlume::{Context, DiagnosticLevel};

fn report_invalid_rule(ctx: &mut Context<'_>) {
    ctx.log_diagnostic(DiagnosticLevel::Error, c"Invalid session rule");
}
```

## Choose a level

| Level | Priority passed to `pam_syslog` | Expected with `LOG_AUTHPRIV` in the guest |
| --- | --- | --- |
| `Error` | `LOG_ERR` (3) | `<83>` |
| `Warning` | `LOG_WARNING` (4) | `<84>` |
| `Info` | `LOG_INFO` (6) | `<86>` |

`ctx.warning(message)` is shorthand for
`ctx.log_diagnostic(DiagnosticLevel::Warning, message)`.
Both methods borrow a `&CStr` and return `()`. Each call submits once,
even under `PAM_SILENT`, without a conversation or retry.
[`pam_syslog`](https://man7.org/linux/man-pages/man3/pam_syslog.3.html)
reports no delivery status. The module still chooses its callback result.

## Why a warning alone falls short

Use `warning` for a case like
[Irlume's keyring handoff failure](https://github.com/archledger/irlume/blob/8b104ba6db1bca7500a5f023f643271832ba5d97/crates/irlume-pam/src/lib.rs#L1379-L1389).
Two other modules illustrate when to choose a different level.

- [Linux-PAM 1.7.4 `pam_access`](https://github.com/linux-pam/linux-pam/blob/a9eba8dc365abcf52e747240a67c280cf7050bfd/modules/pam_access/pam_access.c#L1180-L1185)
  logs an error and returns `PAM_ABORT` if argument parsing fails.
  A process's [priority mask](https://man7.org/linux/man-pages/man3/setlogmask.3.html)
  can admit errors but discard warnings before any text filter sees them.
- [`pam_cgroup` 0.1.0](https://github.com/lu-zero/cg-rs/blob/a98dff9ada57a95b2f8721fafdbdb779cfb84333/pam_cgroup/src/pam_mod.rs#L129-L152)
  reports successful session placement at info level and failures at
  error level. A warning on success could trigger an alert on every login.
  A port could use fixed text such as `Session placement rule applied`
  and omit user IDs, process IDs and paths.

## Keep sensitive data out of diagnostics

Pamlume passes the message to [Linux-PAM](../src/native.rs) as the single
argument to a fixed `%s` format. Percent signs and non-UTF-8 bytes pass
through literally. These methods leave the process priority mask unchanged.

Use only trusted, nonsensitive, single-line text. Exclude identities,
secrets and untrusted input. Pamlume adds no identity fields and performs
no sanitization. [Linux-PAM 1.7.4](https://github.com/linux-pam/linux-pam/blob/a9eba8dc365abcf52e747240a67c280cf7050bfd/libpam/pam_syslog.c#L47-L115)
adds `LOG_AUTHPRIV` (falling back to `LOG_AUTH`) and can prefix the
module, service and operation. A fixed message cannot guarantee privacy
or control where the record goes.

## Compatibility and checks before release

Review [extension methods and wildcard matches](compatibility.md#diagnostic-levels-in-development)
when updating. An existing extension named `log_diagnostic` can silently
change meaning if the new inherent method takes precedence.

**Offline.** The [unit tests](../src/context.rs) intercept `pam_syslog`
and check the handle, priority, format and literal bytes for each level
and the existing `warning` method with silence on and off. These tests
cannot establish delivery to a log receiver.

**Pending release verification.** Alongside the existing
[warning checks](../tests/native/message.h), `stack-message` handle 1 uses
[fixture selectors](../tests/consumers/fixture.rs) 204 (Error), 205 (Warning)
and 206 (Info) with silence off and on. Each must return `PAM_PERM_DENIED`
without increasing the five display prompts. In approved
[disposable offline guests](qualification.md), require one datagram per
case at the private receiver with the expected priority, prefix and
literal bytes, the musl newline where applicable and no extra packets.
Repeat without a receiver. Require unchanged results and zero conversations
in both runs. Never use a host logger. Defer the addition if it would
displace any [release check](releasing.md).
