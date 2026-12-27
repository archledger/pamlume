// SPDX-License-Identifier: MIT OR Apache-2.0
// Build-only controls appended to module.rs. Each rejection changes one site.

pub struct Unimplemented;

pub fn traits() {
    fn require_clone<T: Clone>() {}
    fn require_send<T: Send>() {}
    fn require_sync<T: Sync>() {}
    require_clone::<Status>();
    require_send::<Status>();
    require_sync::<Status>();
}

pub fn retain<T: 'static>(_: T) {}

pub struct BorrowCheck;

impl Account for BorrowCheck {
    fn check_account(ctx: &mut Context<'_>, _: AccountFlags, args: Arguments<'_>) -> Status {
        fn scoped<T>(_: T) {}
        scoped(ctx);
        scoped(args.as_slice().first().copied());
        scoped(args);
        Status::PERM_DENIED
    }
}

pub fn raw() {
    use pamlume::__private;
    use std::ptr::null_mut;

    // SAFETY: Null handles and empty argument vectors require no live storage.
    unsafe {
        __private::authenticate::<Probe>(null_mut(), 0, 0, null_mut());
        __private::set_credentials::<Probe>(null_mut(), 0, 0, null_mut());
        __private::check_account::<Probe>(null_mut(), 0, 0, null_mut());
        __private::open_session::<Probe>(null_mut(), 0, 0, null_mut());
        __private::close_session::<Probe>(null_mut(), 0, 0, null_mut());
        __private::change_token::<Probe>(null_mut(), 0, 0, null_mut());
    }
}

pub fn prompt_control(ctx: &mut Context<'_>) {
    fn check_reply<T: Sized>() {}
    check_reply::<pamlume::Reply<'_>>();
    let _ = ctx.prompt(pamlume::Echo::Off, c"", |reply| reply.expose_bytes().len());
}

pub fn batch_control(ctx: &mut Context<'_>) {
    fn check_batch<T: 'static + Sized>() {}
    check_batch::<pamlume::Replies<'static>>();
    let messages = [pamlume::Message::EchoOff(c"")];
    let _ = ctx.converse(&messages, |batch| batch.get(0).is_some());
}

pub fn password_control(ctx: &mut Context<'_>) {
    fn check_old<T: Sized>() {}
    fn check_new<T: Sized>() {}
    check_old::<pamlume::OldPassword<'_>>();
    check_new::<pamlume::NewPassword<'_>>();
    let mut access = ctx.password().unwrap();
    let _ = access.acquire_old(None, |old| old.expose_bytes().len());
    let _ = access.acquire_new(None, |new| new.expose_bytes().len());
}
