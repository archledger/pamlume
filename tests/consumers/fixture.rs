// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    Arguments, AuthToken, Context, DisplaySink, EnvError, Error, MessageOutcome, Status,
    TokenAcquisition, TokenError, UserAcquisition, UserSource,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "decision.rs"]
mod decision;

// SAFETY: Only the C test driver supplies these imports. It checks address
// ownership without dereferencing origin and retains no pointers.
unsafe extern "C" {
    safe fn pamlume_test_event(
        origin: *const c_void,
        op: i32,
        bits: i32,
        unknown: i32,
        silent: i32,
        detail: i32,
        args: i32,
        items: i32,
    ) -> i32;
    safe fn pamlume_test_return(status: i32);
    safe fn pamlume_test_drop(transaction: i32, generation: i32);
}

struct Payload;

impl Drop for Payload {
    fn drop(&mut self) {
        panic!("fixture disposal");
    }
}

fn acquire(ctx: &mut Context<'_>, selector: i32) -> Status {
    // The driver selects a prompt, never the result of this callback.
    let (prompt, expected) = match selector {
        100 => (Some(c"Probe %s: "), c"\xffprobe"),
        101 => (None, c"probe-user-42"),
        102 => (Some(c""), c""),
        _ => return Status::SERVICE_ERR,
    };
    let status = decision::decide(ctx, prompt, expected);
    if status == Status::PERM_DENIED
        && !matches!(ctx.cached_user(), Ok(Some(cached)) if cached.as_c_str() == expected)
    {
        return Status::SERVICE_ERR;
    }
    status
}

fn batch(ctx: &mut Context<'_>, selector: i32) -> Status {
    use super::{ConversationError, Message, PromptOutcome};
    let mixed = [
        Message::Info(c"100% %s"),
        Message::EchoOn(c""),
        Message::Error(c"\xfe%%"),
        Message::EchoOff(c"Second"),
    ];
    let maximum = [Message::EchoOff(c"Field"); 32];
    let messages: &[_] = match selector {
        600 => &mixed,
        601 => &maximum,
        _ => return Status::SERVICE_ERR,
    };
    let mut reads = 0;
    let result = ctx.converse(messages, |batch| {
        reads += 1;
        if batch.get(messages.len()).is_some() {
            return false;
        }
        if selector == 601 {
            return (0..32).all(|i| {
                batch
                    .get(i)
                    .is_some_and(|r| r.expose_bytes() == [i as u8 + 1])
            });
        }
        batch.get(0).is_none()
            && batch.get(1).is_some_and(|r| r.expose_bytes().is_empty())
            && batch.get(2).is_none()
            && batch
                .get(3)
                .is_some_and(|r| r.expose_bytes() == b"\xffbatch-marker")
    });
    if ctx.with_cached_token(|_| ()) != Ok(None) {
        return Status::SERVICE_ERR;
    }
    match (result, reads) {
        (Ok(PromptOutcome::Reply(true)), 1) => Status::PERM_DENIED,
        (Ok(PromptOutcome::Silent), 0) => Status::AUTHINFO_UNAVAIL,
        (Ok(PromptOutcome::Pending), 0) => Status::INCOMPLETE,
        (Err(ConversationError::InvalidResponse), 0) => Status::SYSTEM_ERR,
        (Err(ConversationError::Access(Error::Pam(Status::CONV_ERR))), 0) => Status::CONV_ERR,
        (Err(ConversationError::Access(Error::Pam(Status::INCOMPLETE))), 0) => Status::AUTH_ERR,
        (Err(ConversationError::Access(Error::UnknownStatus(99))), 0) => Status::BUF_ERR,
        _ => Status::SERVICE_ERR,
    }
}

fn input(ctx: &mut Context<'_>, selector: i32) -> Status {
    use super::{Echo, PromptOutcome};
    let (echo, text, expected) = match selector {
        500 => (Echo::Off, c"\xfe%s %%", c"\xffhidden-marker"),
        501 => (Echo::On, c"100% %s", c"\xffvisible-marker"),
        502 => (Echo::Off, c"", c""),
        _ => return Status::SERVICE_ERR,
    };
    let mut reads = 0;
    let result = ctx.prompt(echo, text, |reply| {
        reads += 1;
        reply.expose_bytes() == expected.to_bytes()
    });
    if ctx.with_cached_token(|_| ()) != Ok(None) {
        return Status::SERVICE_ERR;
    }
    match (result, reads) {
        (Ok(PromptOutcome::Reply(true)), 1) => Status::PERM_DENIED,
        (Ok(PromptOutcome::Silent), 0) => Status::AUTHINFO_UNAVAIL,
        (Ok(PromptOutcome::Pending), 0) => Status::INCOMPLETE,
        (Err(Error::InvalidOutput), 0) => Status::SYSTEM_ERR,
        (Err(Error::Pam(Status::CONV_ERR)), 0) => Status::CONV_ERR,
        (Err(Error::Pam(Status::INCOMPLETE)), 0) => Status::AUTH_ERR,
        (Err(Error::UnknownStatus(99)), 0) => Status::BUF_ERR,
        _ => Status::SERVICE_ERR,
    }
}

fn display(ctx: &mut Context<'_>, selector: i32) -> Status {
    use super::DiagnosticLevel;

    let result = match selector {
        200 => {
            ctx.warning(c"probe %s %% %m \xff");
            DisplaySink::info(ctx, c"100% %s %%")
        }
        201 => DisplaySink::error(ctx, c"\xffprobe"),
        202 => DisplaySink::info(ctx, c""),
        203 => {
            let Ok(long) = std::ffi::CString::new([b'x'; 513]) else {
                return Status::SERVICE_ERR;
            };
            DisplaySink::error(ctx, &long)
        }
        _ => {
            let (level, text) = match selector {
                204 => (DiagnosticLevel::Error, c"error %s %% %m \xff"),
                205 => (DiagnosticLevel::Warning, c"warning %s %% %m \xff"),
                206 => (DiagnosticLevel::Info, c"info %s %% %m \xff"),
                _ => return Status::SERVICE_ERR,
            };
            ctx.log_diagnostic(level, text);
            return Status::PERM_DENIED;
        }
    };
    match result {
        Ok(MessageOutcome::Accepted) => Status::PERM_DENIED,
        Ok(MessageOutcome::Silent) => Status::AUTHINFO_UNAVAIL,
        Ok(MessageOutcome::Pending) => Status::INCOMPLETE,
        Err(Error::Pam(status @ (Status::CONV_ERR | Status::BUF_ERR | Status::ABORT))) => status,
        Err(Error::Pam(Status::INCOMPLETE)) => Status::AUTH_ERR,
        _ => Status::SERVICE_ERR,
    }
}

fn rejects_tokens(ctx: &mut Context<'_>) -> bool {
    let mut called = false;
    let cached = ctx.with_cached_token(|_| called = true);
    let acquired = ctx.acquire_token(None, |_| called = true);
    let set = ctx.set_token(c"");
    let clear = ctx.clear_token();
    !called
        && cached == Err(TokenError::WrongCallback)
        && matches!(acquired, Err(TokenError::WrongCallback))
        && set == Err(TokenError::WrongCallback)
        && clear == Err(TokenError::WrongCallback)
}

fn passwords(ctx: &mut Context<'_>, action: i32, bits: i32, second: bool) -> Status {
    use super::PasswordError::{Access, WrongPhase};
    use super::TokenAcquisition::{Available, Silent};

    // Scenario numbers correspond to password_case in the independent driver.
    const MISSING_OLD: i32 = 702;
    const STOP: i32 = 703;
    const EMPTY: i32 = 708;
    const PAUSE: i32 = 709;
    const MISSING_NEW: i32 = 711;
    let preliminary = bits & 0x4000 != 0;
    let silent = bits & 0x8000 != 0;
    let missing_old = action == MISSING_OLD;
    let missing_new = action == MISSING_NEW;
    let old_bytes: &[u8] = if action == EMPTY {
        b""
    } else {
        b"\xffold-marker"
    };
    let new_bytes: &[u8] = if action == EMPTY {
        b""
    } else {
        b"\xfenew-marker"
    };
    let old = |v: super::OldPassword<'_>| v.expose_bytes() == old_bytes;
    let new = |v: super::NewPassword<'_>| v.expose_bytes() == new_bytes;
    let Ok(mut access) = ctx.password() else {
        return Status::SERVICE_ERR;
    };
    let old_present = !silent && !missing_old && (second || !preliminary);
    if access.with_cached_old(old) != Ok(old_present.then_some(true)) {
        return Status::SERVICE_ERR;
    }
    let mut unexpected = false;
    let mut reads = 0;
    let acquired = if preliminary {
        if access.with_cached_new(|_| unexpected = true) != Err(WrongPhase)
            || access.acquire_new(None, |_| unexpected = true).err() != Some(WrongPhase)
            || unexpected
        {
            return Status::SERVICE_ERR;
        }
        if !second && missing_old {
            return Status::SUCCESS;
        }
        access.acquire_old((action != EMPTY).then_some(c"Prior %s %%: "), |v| {
            reads += 1;
            old(v)
        })
    } else {
        let present = !silent && !missing_new && second;
        if access.acquire_old(None, |_| unexpected = true).err() != Some(WrongPhase)
            || unexpected
            || access.with_cached_new(new) != Ok(present.then_some(true))
        {
            return Status::SERVICE_ERR;
        }
        if !second && missing_new {
            return Status::SUCCESS;
        }
        access.acquire_new((action != EMPTY).then_some(c"Next %s %%: "), |v| {
            reads += 1;
            new(v)
        })
    };
    let cached = if preliminary {
        access.with_cached_old(old)
    } else {
        access.with_cached_new(new)
    };
    match acquired {
        Ok(Available(true)) if !silent && reads == 1 && cached == Ok(Some(true)) => {}
        Ok(Silent) if silent && reads == 0 && cached == Ok(None) => {}
        Err(Access(Error::Pam(code))) if reads == 0 && cached == Ok(None) => return code,
        _ => return Status::SERVICE_ERR,
    }
    match (preliminary, second, action) {
        (true, _, STOP) => Status::TRY_AGAIN,
        (false, true, PAUSE) => Status::INCOMPLETE,
        (false, true, _) => Status::PERM_DENIED,
        _ => Status::SUCCESS,
    }
}

fn tokens(ctx: &mut Context<'_>, first: bool, bits: i32) -> Result<bool, TokenError> {
    use TokenAcquisition::{Available, Silent};

    let mut unexpected = false;
    if ctx.with_cached_token(|_| unexpected = true)?.is_some() || unexpected {
        return Ok(false);
    }
    let generated = [u8::MAX, 1, 0];
    let Ok(marker) = std::ffi::CStr::from_bytes_with_nul(&generated) else {
        return Ok(false);
    };
    let mut reads = 0;
    let mut assigned = |token: AuthToken<'_>| {
        reads += 1;
        token.expose_bytes() == marker.to_bytes()
    };
    if first {
        let missing = ctx.acquire_token(None, |_| unexpected = true);
        if bits != 0
            || missing.err() != Some(TokenError::Access(Error::Pam(Status::AUTH_ERR)))
            || ctx.with_cached_token(|_| unexpected = true)?.is_some()
            || unexpected
        {
            return Ok(false);
        }
        ctx.set_token(marker)?;
        return Ok(matches!(ctx.acquire_token(None, assigned)?, Available(true)) && reads == 1);
    }

    let literal = Some(c"Probe %s %%: ");
    match bits {
        0x8000 => {
            if !matches!(ctx.acquire_token(literal, |_| unexpected = true)?, Silent) || unexpected {
                return Ok(false);
            }
            ctx.set_token(c"")?;
            let empty = |token: AuthToken<'_>| token.expose_bytes().is_empty();
            if ctx.with_cached_token(empty)? != Some(true)
                || !matches!(ctx.acquire_token(None, empty)?, Available(true))
            {
                return Ok(false);
            }
            ctx.set_token(marker)?;
            if ctx.with_cached_token(&mut assigned)? != Some(true)
                || !matches!(ctx.acquire_token(literal, assigned)?, Available(true))
                || reads != 2
            {
                return Ok(false);
            }
            ctx.clear_token()?;
            Ok(ctx.with_cached_token(|_| unexpected = true)?.is_none() && !unexpected)
        }
        0 | 0x100001 => {
            let (prompt, attempt) = if bits == 0 { (literal, 2) } else { (None, 5) };
            let mut received = |token: AuthToken<'_>| {
                reads += 1;
                token.expose_bytes() == [u8::MAX, attempt]
            };
            Ok(
                matches!(ctx.acquire_token(prompt, &mut received)?, Available(true))
                    && ctx.with_cached_token(&mut received)? == Some(true)
                    && matches!(ctx.acquire_token(None, received)?, Available(true))
                    && reads == 3,
            )
        }
        1 | 0x100000 => {
            let failed = ctx.acquire_token(literal, |_| unexpected = true);
            Ok(
                failed.err() == Some(TokenError::Access(Error::Pam(Status::AUTHTOK_ERR)))
                    && ctx.with_cached_token(|_| unexpected = true)?.is_none()
                    && !unexpected,
            )
        }
        _ => Ok(false),
    }
}

fn environment(ctx: &mut Context<'_>, user: i32, bits: i32) -> Result<bool, EnvError> {
    let (seed, value) = match user {
        1 => (c"first\xff", c"=one =\xfe"),
        3 => (c"second\xfe", c"=two =\xff"),
        _ => return Ok(false),
    };
    let key = c"PAMLUME_PROBE";
    let longer = c"PAMLUME_PROBE_MORE";
    // The sandbox supplies PWD only in the process. Query PAM alone.
    if ctx.env_var(c"PWD")?.is_some() || ctx.env_var(longer)?.as_deref() != Some(seed) {
        return Ok(false);
    }
    let prior = ctx.env_var(key)?;
    match bits {
        0 if prior.is_none() => {
            for bad in [c"", c"=bad", c"PAMLUME_PROBE_MORE=bad"] {
                if ctx.env_var(bad) != Err(EnvError::InvalidName)
                    || ctx.set_env(bad, value) != Err(EnvError::InvalidName)
                    || ctx.remove_env(bad) != Err(EnvError::InvalidName)
                    || ctx.env_var(key)?.is_some()
                    || ctx.env_var(longer)?.as_deref() != Some(seed)
                {
                    return Ok(false);
                }
            }
            ctx.set_env(key, c"")?;
            Ok(ctx.env_var(key)?.as_deref() == Some(c""))
        }
        0x8000 if prior.as_deref() == Some(c"") => {
            ctx.set_env(key, value)?;
            Ok(ctx.env_var(key)?.as_deref() == Some(value))
        }
        0x8001 if prior.as_deref() == Some(value) => {
            ctx.set_env(key, c"replacement")?;
            let replaced = ctx.env_var(key)?;
            ctx.remove_env(key)?;
            Ok(ctx.env_var(key)?.is_none()
                && ctx.remove_env(key) == Err(EnvError::Native(Error::Pam(Status::BAD_ITEM)))
                && prior.as_deref() == Some(value)
                && replaced.as_deref() == Some(c"replacement"))
        }
        _ => Ok(false),
    }
}

struct Marker {
    state: decision::MarkerState,
    generation: i32,
    drops: std::sync::Arc<AtomicUsize>,
}

impl Drop for Marker {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
        pamlume_test_drop(self.state.transaction, self.generation);
    }
}

/// # Safety
/// Only the private stack-data driver may call this, with this fixture as
/// the sole module on a fresh, fixed-service transaction through pam_end.
unsafe fn module_data(
    ctx: &mut Context<'_>,
    transaction: i32,
    user: i32,
    bits: i32,
) -> Result<bool, Error> {
    let key = c"pamlume.fixture.marker";
    // SAFETY: Only this build writes the key, always as Marker. The snapshot
    // keeps an independent counter alive without borrowing the stored object.
    let prior = unsafe { ctx.with_data(key, |m: &Marker| (m.state, m.drops.clone())) }?;
    let Some(state) =
        decision::next_marker(transaction, user, bits, prior.as_ref().map(|m| m.0), None)
    else {
        return Ok(false);
    };
    let old = prior.map(|m| m.1);
    if old.as_ref().is_some_and(|n| n.load(Ordering::Relaxed) != 0) {
        return Ok(false);
    }
    let generation = match bits {
        0 => 1,
        0x8000 => 2,
        0x8001 => 3,
        _ => return Ok(false),
    };
    let marker = Marker {
        state,
        generation,
        drops: Default::default(),
    };
    // SAFETY: The key and arguments are independent of the old value.
    // The pinned libpam transfers ownership only on success. Drop only counts.
    unsafe { ctx.set_data(key, marker) }?;
    if old.is_some_and(|n| n.load(Ordering::Relaxed) != 1) {
        return Ok(false);
    }
    // SAFETY: The same exclusive callback just registered this live Marker.
    let current = unsafe {
        ctx.with_data(key, |m: &Marker| {
            m.state == state && m.generation == generation && m.drops.load(Ordering::Relaxed) == 0
        })
    }?;
    Ok(current == Some(true))
}

pub(super) fn event(
    ctx: &mut Context<'_>,
    args: Arguments<'_>,
    op: i32,
    bits: i32,
    unknown: i32,
    silent: bool,
    detail: i32,
) -> Status {
    let service = ctx.service();
    let acquiring = service.as_deref() == Ok(c"stack-user");
    let first = service.as_deref() == Ok(c"stack-first");
    let direct = [c"probe-first", c"", c"\xffprobe", c"probe-first"];
    let args = match (args.as_slice(), service.as_deref()) {
        ([], Ok(s)) if s == c"pamlume-test" => 0,
        (a, Ok(s)) if s == c"pamlume-test" && a == direct => 1,
        (a, Ok(s)) if first && a == [c"A", s, c"use_first_pass"] => i32::from(b'A'),
        (_, _) if first => -1,
        ([tag, name, option], Ok(s))
            if *name == s
                && *tag == c"B"
                && *option == c"use_first_pass"
                && (s == c"stack-password" || s == c"stack-authtok") =>
        {
            i32::from(b'B')
        }
        ([tag, name, option], Ok(s))
            if *name == s && *tag == c"A" && *option == c"use_authtok" && s == c"stack-authtok" =>
        {
            i32::from(b'A')
        }
        ([tag, name], Ok(s)) if *name == s && *tag == c"A" => i32::from(b'A'),
        ([tag, name], Ok(s)) if *name == s && *tag == c"B" => i32::from(b'B'),
        _ => -1,
    };
    let user = match ctx.cached_user() {
        Ok(None) => 0,
        Ok(Some(user)) if user.as_c_str() == c"probe-user-42" => 1,
        Ok(Some(user)) if user.as_c_str() == c"" => 2,
        Ok(Some(user)) if user.as_c_str() == c"probe-user-84" => 3,
        Ok(Some(user)) if acquiring && user.as_c_str() == c"\xffprobe" => 4,
        _ => -1,
    };
    let expected = match (service.as_deref().map(|s| s.to_bytes()), user, silent) {
        (Ok(b"stack-empty"), _, _) => [Some(c""); 4],
        (Ok(b"stack-repeat"), _, false) => {
            [c"requester\xfc", c"host\xff", c"tty\xfe", c"x\xfd"].map(Some)
        }
        (Ok(b"stack-repeat"), _, true) => [None, None, Some(c":7"), None],
        (Ok(b"stack-parallel"), 1, false) => [c"req1", c"one", c"/dev/tty1", c":1"].map(Some),
        (Ok(b"stack-parallel"), 3, false) => [c"req2", c"two", c"/dev/tty2", c":2"].map(Some),
        (Ok(b"stack-parallel"), 1, true) => [Some(c"req3"), Some(c"three"), None, Some(c":3")],
        (Ok(b"stack-parallel"), 3, true) => [c"req4", c"four", c":4", c":5"].map(Some),
        _ => [None; 4],
    };
    let items = match [
        ctx.requesting_user(),
        ctx.remote_host(),
        ctx.tty(),
        ctx.x_display(),
    ] {
        [Ok(r), Ok(h), Ok(t), Ok(x)]
            if [r.as_deref(), h.as_deref(), t.as_deref(), x.as_deref()] == expected =>
        {
            user
        }
        _ => -1,
    };
    let action = pamlume_test_event(
        event as *const c_void,
        op,
        bits,
        unknown,
        silent.into(),
        detail,
        args,
        items,
    );
    let status = if op != 5 && !matches!(ctx.password(), Err(TokenError::WrongCallback)) {
        Status::SERVICE_ERR
    } else if service.as_deref() == Ok(c"stack-password")
        || service.as_deref() == Ok(c"stack-authtok")
    {
        if op == 5 && rejects_tokens(ctx) && (700..=712).contains(&action) {
            passwords(ctx, action, bits, args == i32::from(b'B'))
        } else {
            Status::SERVICE_ERR
        }
    } else if acquiring {
        match (op, detail) {
            (5, 1) => Status::SUCCESS,
            (0, _) | (5, 2) => acquire(ctx, action),
            _ => Status::SERVICE_ERR,
        }
    } else if service.as_deref() == Ok(c"stack-message") {
        match op {
            0 => display(ctx, action),
            _ => Status::SERVICE_ERR,
        }
    } else if service.as_deref() == Ok(c"stack-conversation") && op == 0 {
        batch(ctx, action)
    } else if service.as_deref() == Ok(c"stack-prompt") {
        match op {
            0 => input(ctx, action),
            _ => Status::SERVICE_ERR,
        }
    } else if first || service.as_deref() == Ok(c"stack-token") {
        if op == 0
            && args == i32::from(b'A')
            && items == 1
            && action == 400
            && tokens(ctx, first, bits) == Ok(true)
        {
            Status::PERM_DENIED
        } else {
            Status::SERVICE_ERR
        }
    } else if service.as_deref() == Ok(c"stack-full") && op != 0 && !rejects_tokens(ctx) {
        Status::SERVICE_ERR
    } else if service.as_deref() == Ok(c"stack-env") {
        if op == 2 && environment(ctx, items, bits) == Ok(true) {
            Status::PERM_DENIED
        } else {
            Status::SERVICE_ERR
        }
    } else if service.as_deref() == Ok(c"stack-data") {
        if op == 2
            && args == i32::from(b'A')
            && matches!(action, 301..=303)
            // SAFETY: The private driver verified the sole account rule and /fixture.so.
            // Each thread keeps one fixed service through pam_end, without recursion or fork.
            && unsafe { module_data(ctx, action - 300, items, bits) } == Ok(true)
        {
            Status::PERM_DENIED
        } else {
            Status::SERVICE_ERR
        }
    } else {
        match action {
            -1 => panic!("fixture unwind"),
            -2 => std::panic::panic_any(Payload),
            0..=31 => STATUSES[action as usize],
            _ => Status::SERVICE_ERR,
        }
    };
    pamlume_test_return(status.code());
    status
}

// The driver selects by index and checks each named result against the C headers.
const STATUSES: [Status; 32] = [
    Status::SUCCESS,
    Status::OPEN_ERR,
    Status::SYMBOL_ERR,
    Status::SERVICE_ERR,
    Status::SYSTEM_ERR,
    Status::BUF_ERR,
    Status::PERM_DENIED,
    Status::AUTH_ERR,
    Status::CRED_INSUFFICIENT,
    Status::AUTHINFO_UNAVAIL,
    Status::USER_UNKNOWN,
    Status::MAXTRIES,
    Status::NEW_AUTHTOK_REQD,
    Status::ACCT_EXPIRED,
    Status::SESSION_ERR,
    Status::CRED_UNAVAIL,
    Status::CRED_EXPIRED,
    Status::CRED_ERR,
    Status::NO_MODULE_DATA,
    Status::CONV_ERR,
    Status::AUTHTOK_ERR,
    Status::AUTHTOK_RECOVERY_ERR,
    Status::AUTHTOK_LOCK_BUSY,
    Status::AUTHTOK_DISABLE_AGING,
    Status::TRY_AGAIN,
    Status::IGNORE,
    Status::ABORT,
    Status::AUTHTOK_EXPIRED,
    Status::MODULE_UNKNOWN,
    Status::BAD_ITEM,
    Status::CONV_AGAIN,
    Status::INCOMPLETE,
];
