# Who owns a PAM reply?

The native call determines who must release the memory. A string's contents
and echo style say nothing about ownership. An empty string is a present
allocation. A null pointer carries no bytes and cannot become an owned reply.

| Source | Owner and access |
| --- | --- |
| Authentication token from `pam_get_item` or `pam_get_authtok` | PAM owns the token. The reader borrows it while the context is exclusively borrowed. Pamlume does not copy, retain, overwrite or free this storage. Explicit replacement and clearing go through PAM. |
| Successful `pam_prompt` with a response slot | Linux-PAM frees the array. The caller owns the returned string and must guard it before calling a reader. For a display-only call with no slot, Linux-PAM handles any returned string too. |
| Successful direct conversation | The calling module owns the entire response array and each allocated string. Guard the array before inspecting even the first element. Release all strings and the array even if a later entry is rejected. |
| Copies made by a consumer | The consumer must protect and dispose of them. A scoped reader cannot prevent copying. |

`Context::prompt` uses the owned-string guard for both echo styles. Its
scoped `Reply` borrows the bytes during one reader call. No reply is
cached as a password. Direct batch conversations remain outside this API.

## Trusted application contract

Keep the conversation function and its state live throughout the transaction.
Do not re-enter the handle, retain or change borrowed messages, or unwind
across the C boundary. On success, supply one initialized contiguous array
with an entry for each message in order and zero response codes. Each input
reply must be a separate writable NUL-terminated C string. A display entry
can have a null string. The array and strings must be disjoint allocation
bases compatible with C `free`. Relinquish all access on transfer.

On failure, including pending input (`PAM_CONV_AGAIN`), the conversation
must dispose of partial allocations and return no response. Check status
before looking at output. Never read an unspecified slot, even to attempt
cleanup. Linux-PAM 1.7.3 can forward a string supplied in violation of this
contract even on failure. Such applications are unsupported.

Null and status checks cannot prove provenance, extent, termination,
writability or exclusivity. A dangling pointer, shared buffer or mismatched
allocator can cause undefined behavior. If ownership cannot be established,
do not use that operation.

## Cleanup and its limits

The private guard consumes a unique C allocation. Its reader borrows the
original bytes, excluding the NUL, without UTF-8 conversion. On return or
ordinary Rust unwind, the guard writes zero to each byte before the first
NUL with a volatile byte store, then calls C `free` once on the original
base. The terminator already holds zero. No Rust container takes ownership.

This covers only those bytes while the guard runs. Volatile writes provide
no synchronization or guarantee of physical erasure. Aborts, process death,
skipped destructors, padding, spare capacity, registers, copies and storage
held by PAM, the application or consumer are outside the guarantee. A panic
hook can run before cleanup. Never include reply bytes in diagnostics.

The Rust tests observe synthetic buffers immediately before deallocation,
including on reader panic. The isolated `stack-reply` comparison checks
the native handoff separately. See the [implementation references](provenance.md#conversation-ownership).
