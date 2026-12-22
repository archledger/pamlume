# Tracing a private Linux-PAM transaction

**Design only.** A synthetic Rust application would exercise the
[proposed client](client-design.md) to answer two questions after a
failure. Which step stopped the attempt? What still needs cleanup?
Pamlume remains module-only. These are expected traces and future tests.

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

## Expected traces

Read each row left to right. Start once successfully unless shown.
Use the [transition table's flags](client-design.md#state-transitions).
Unmarked calls succeed. Status names omit `PAM_`. The last column gives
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
Reject changed flags or a different operation locally without changing
the trace. Reject missing or changed replay without releasing a reply.

## Evidence required after approval

Before implementation require explicit product approval, independent
reviewer acceptance of callback lifetime and a maintainer able to run
the guest matrix. Record the decision separately. Keep unresolved ABI
or lifetime cases on hold. Module releases remain independent.

* **First tests.** In the isolated guest, require
  `cargo test --locked --offline --features client --test client` to fail
  on the missing behavior before implementing transitions. Cover
  `start_error_has_no_end`,
  `account_rejection_stops_session`, `cancel_pending_once`,
  `session_error_releases_credentials`, `end_failure_is_reported_once`
  and `conversation_lives_through_end`. Check compile failures for moving
  or sharing a transaction across threads and using it after finish.
* **Comparison.** Repeat successes, every failure point, pending input
  and abandonment at each live state with an independent C application
  in separate workers. Match flags, order, callback counts, native
  results, end argument and return, resource counters and disposal.
  Compare allocation transfers and releases without logging addresses.
  Retain no identities, messages or replies. Deliberately corrupt an
  expected status to prove the comparison fails.
* **Fault injection.** Use a test double for failed start with an
  undefined output slot, unknown results and failed end. Observe stable
  `appdata_ptr` through end, refused interaction during cleanup and
  exactly one disposal after proven quiescence. Retain disabled storage
  through exit on uncertain teardown. Check that a callback fault masked
  by successful open still fails the attempt and requires close.
* **Conversation.** Check [C signatures](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_appl.h),
  sizes, alignments, offsets, constants and the [batch contract](client-design.md#one-batch-one-transfer).
  Exercise count and length limits, mixed styles, malformed input and
  reentry. Inject ordinary panics during conversion, handling and
  disposal. Fail each reply `malloc` in turn. Verify untouched output,
  wiping and matching `free` calls on failure, one transfer and one
  native free per allocation on success. No unwind may cross C.
* **Compatibility.** Repeat [F1 policy checks](../tests/policy.py), policy
  tests and [common checks](../README.md#reproducing-the-checks) on Rust
  1.88.0 and stable. Require one package with zero Cargo dependencies.
  Check default, no-default, client and all features. Build downstream
  editions 2021 and 2024 separately and together with one enabling the
  client at the same 40-character Git pin. Verify [feature unification](https://github.com/rust-lang/cargo/blob/rust-1.88.0/src/doc/src/reference/features.md#feature-unification),
  unchanged default behavior and exact `pam_sm_*` exports for all 15
  group selections. Require none for the application alone. Repeat
  [guest qualification](qualification.md) in debug and release on each
  proposed profile. Record client results separately from module evidence.
