# Severity levels for module diagnostics

**Decision.** Include three levels in the v0.3.0 design. The new API is
still a proposal. Today [`Context::warning`](../src/context.rs) submits
only `LOG_WARNING`. Keep its signature and behavior unchanged.

## Why a warning alone falls short

Keeping just `warning` avoids new public names and still covers
[Irlume's keyring handoff failure](https://github.com/archledger/irlume/blob/8b104ba6db1bca7500a5f023f643271832ba5d97/crates/irlume-pam/src/lib.rs#L1379-L1389).
Two other modules illustrate what a port would lose.

- [Linux-PAM 1.7.4 `pam_access`](https://github.com/linux-pam/linux-pam/blob/a9eba8dc365abcf52e747240a67c280cf7050bfd/modules/pam_access/pam_access.c#L1180-L1185)
  logs an error and returns `PAM_ABORT` if argument parsing fails.
  A process's [priority mask](https://man7.org/linux/man-pages/man3/setlogmask.3.html)
  can admit errors but discard warnings before any text filter sees them.
- [`pam_cgroup` 0.1.0](https://github.com/lu-zero/cg-rs/blob/a98dff9ada57a95b2f8721fafdbdb779cfb84333/pam_cgroup/src/pam_mod.rs#L129-L152)
  reports successful session placement at info level and failures at
  error level. A warning on success could trigger an alert on every login.
  A port could use fixed text such as `Session placement rule applied`
  and omit user IDs, process IDs and paths.

## Proposed module API

Add `log_diagnostic(&mut self, level: DiagnosticLevel, message: &CStr)`
to `Context`, returning `()`. Map the new `pamlume::DiagnosticLevel`
explicitly inside the crate.

| Level | Priority passed to `pam_syslog` | With `LOG_AUTHPRIV` in the guest |
| --- | --- | --- |
| `Error` | `LOG_ERR` (3) | `<83>` |
| `Warning` | `LOG_WARNING` (4) | `<84>` |
| `Info` | `LOG_INFO` (6) | `<86>` |

Reuse the [native declaration](../src/native.rs) without adding a backend,
dependency or native function. Update its warning-only safety contract
and caller together to permit exactly those priorities. Use the
live, exclusive handle, fixed `%s` format and one `const char *`. Keep
both strings readable and immutable through the call. Accept no raw
priority, facility or formatting callback. Pass percent signs and
non-UTF-8 bytes to Linux-PAM literally.

Pamlume would emit no automatic messages and leave the process mask
unchanged. Each explicit call submits once, even under `PAM_SILENT`, without a
conversation or retry. [`pam_syslog`](https://man7.org/linux/man-pages/man3/pam_syslog.3.html)
returns no status and cannot guarantee delivery. The module still chooses
its callback result. `Context::info` and `Context::error` remain user-facing
display operations suppressed by `PAM_SILENT`.

Use only trusted, nonsensitive, single-line text. Exclude identities,
secrets and untrusted input. Pamlume adds no identity fields and performs
no sanitization. [Linux-PAM 1.7.4](https://github.com/linux-pam/linux-pam/blob/a9eba8dc365abcf52e747240a67c280cf7050bfd/libpam/pam_syslog.c#L47-L115)
adds `LOG_AUTHPRIV` (falling back to `LOG_AUTH`) and can prefix the
module, service and operation. A fixed message cannot guarantee privacy
or control where the record goes.

## Compatibility and checks before release

Mark only the new input enum [`#[non_exhaustive]`](https://doc.rust-lang.org/reference/attributes/type_system.html#the-non_exhaustive-attribute)
from the start. Downstream matches need a wildcard so a later level
can be added without breaking them. Preserve [existing exhaustive
matches](compatibility.md#compatibility-across-pre-10-releases) and traits.
Check a renamed dependency and a same-name extension method. The inherent
method can break a call or silently change its meaning. Use
`MyTrait::log_diagnostic(ctx, level, message)` to keep the extension and
import `DiagnosticLevel` explicitly to avoid glob conflicts.

**Offline.** Test builds still link real PAM functions. Keep
`Items::context` restricted to getters. Use a separate private `unsafe`
test constructor that ties the `Context` lifetime to an exclusive borrow
of a fresh `Items`. Permit only `warning` and `log_diagnostic` on it.

Give the [test double](../src/context.rs) a scoped, thread-local
expectation for one call. Compare handle addresses without casting or
dereferencing them. Reject duplicate or unexpected calls and any
conversation. Check for a missing call on normal return. Clear the
expectation on every exit without panicking during unwind. For each level
and the existing `warning`, check both silence states, priority, format,
synthetic bytes including `%s`, `%m` and `\xff`, and unchanged callback results.

**Release only.** Keep every [warning check](../tests/native/message.h).
Add separate synthetic [fixture inputs](../tests/consumers/fixture.rs)
for the three levels with silence on and off. In approved
[disposable offline guests](qualification.md), require one datagram per
case at the private receiver with the expected priority, prefix and
literal bytes, the musl newline where applicable and no extra packets.
Repeat without a receiver. Require unchanged results and zero conversations
in both runs. Never use a host logger. Defer the addition if it would
displace any [release check](releasing.md).
