// SPDX-License-Identifier: MIT OR Apache-2.0
//! Guest-only ABI comparison. No PAM calls or fixture loading.

use std::ffi::{c_char, c_int, c_void};
use std::hint::black_box;
use std::mem::{align_of, offset_of, size_of};

#[path = "../../src/flags.rs"]
mod flags;
#[path = "../../src/native.rs"]
mod native;
#[path = "../../src/status.rs"]
pub mod status;
use flags::{
    AccountFlags, AuthFlags, CredentialFlags, CredentialOperation, PasswordFlags, PasswordPhase,
    SessionFlags,
};
use native::{
    Conv, Conversation, Message, MessageStyle, Response, StringItem, PAM_AUTHTOK, PAM_CONV,
    PAM_MAX_MSG_SIZE, PAM_MAX_NUM_MSG, PAM_OLDAUTHTOK, PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON,
};
use status::Status;

const ITEMS: [c_int; 9] = [
    StringItem::Service as c_int,
    StringItem::User as c_int,
    StringItem::Tty as c_int,
    StringItem::RemoteHost as c_int,
    PAM_CONV,
    PAM_AUTHTOK,
    PAM_OLDAUTHTOK,
    StringItem::RequestingUser as c_int,
    StringItem::XDisplay as c_int,
];
const STYLES: [c_int; 4] = [
    PAM_PROMPT_ECHO_OFF,
    PAM_PROMPT_ECHO_ON,
    MessageStyle::Error as c_int,
    MessageStyle::Info as c_int,
];

// Also reject drift at compile time, even if both sides change together.
const _: () = assert!(matches!(ITEMS, [1, 2, 3, 4, 5, 6, 7, 8, 11]));
const _: () = assert!(matches!(STYLES, [1, 2, 3, 4]));

type Entry = unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut *const c_char) -> c_int;
type Cleanup = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int);
const _: () = assert!(PAM_MAX_NUM_MSG == 32 && PAM_MAX_MSG_SIZE == 512);

// Require the library's exact field types in addition to the layout check.
const _: fn(Message, Response, Conv) = |message, response, conv| {
    let _: c_int = message.style;
    let _: *const c_char = message.message;
    let _: *mut c_char = response.response;
    let _: c_int = response.code;
    let _: Option<
        unsafe extern "C" fn(c_int, *mut *const Message, *mut *mut Response, *mut c_void) -> c_int,
    > = conv.callback;
    let _: *mut c_void = conv.data;
};

fn require_helpers() {
    // Check the actual declarations and require the linker and loader to
    // resolve each address. No transaction is created.
    macro_rules! helper {
        ($name:ident, $signature:ty) => {{
            let pointer: $signature = native::$name;
            black_box(pointer);
        }};
    }
    black_box(native::release as unsafe fn(std::ptr::NonNull<c_char>));
    helper!(
        pam_get_data,
        unsafe extern "C" fn(*const c_void, *const c_char, *mut *const c_void) -> c_int
    );
    helper!(
        pam_set_data,
        unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, Cleanup) -> c_int
    );
    helper!(
        pam_get_item,
        unsafe extern "C" fn(*const c_void, c_int, *mut *const c_void) -> c_int
    );
    helper!(
        pam_set_item,
        unsafe extern "C" fn(*mut c_void, c_int, *const c_void) -> c_int
    );
    helper!(
        pam_get_authtok,
        unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *const c_char) -> c_int
    );
    helper!(
        pam_getenv,
        unsafe extern "C" fn(*mut c_void, *const c_char) -> *const c_char
    );
    helper!(
        pam_putenv,
        unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int
    );
    helper!(
        pam_get_user,
        unsafe extern "C" fn(*mut c_void, *mut *const c_char, *const c_char) -> c_int
    );
    helper!(
        pam_prompt,
        unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *const c_char, ...) -> c_int
    );
    helper!(
        pam_syslog,
        unsafe extern "C" fn(*const c_void, c_int, *const c_char, ...)
    );
}

fn layout<T>(label: &str) {
    println!("{label} {} {}", size_of::<T>(), align_of::<T>());
}

fn flags() {
    let auth = AuthFlags::from(0x8001);
    let account = AccountFlags::from(0x8001);
    let session = SessionFlags::from(0x8000);
    assert!(auth.silent() && auth.disallow_null_token() && auth.unknown_bits() == 0);
    assert!(account.silent() && account.disallow_null_token() && account.unknown_bits() == 0);
    assert!(session.silent() && session.unknown_bits() == 0);
    assert_eq!(auth.bits(), account.bits());
    for bits in [0, 1, 0x8000] {
        let auth = AuthFlags::from(bits);
        let account = AccountFlags::from(bits);
        assert_eq!(auth.silent(), bits == 0x8000);
        assert_eq!(auth.disallow_null_token(), bits == 1);
        assert_eq!(account.silent(), auth.silent());
        assert_eq!(account.disallow_null_token(), auth.disallow_null_token());
    }
    println!(
        "silent {} null {}",
        session.bits(),
        auth.bits() ^ session.bits()
    );

    for (bits, operation) in [
        (2, CredentialOperation::Establish),
        (4, CredentialOperation::Delete),
        (8, CredentialOperation::Reinitialize),
        (16, CredentialOperation::Refresh),
    ] {
        let flags = CredentialFlags::try_from(bits | 0x8000).unwrap();
        assert!(flags.silent() && flags.unknown_bits() == 0);
        assert_eq!(flags.operation(), operation);
        println!("credential {bits} {}", flags.bits());
    }
    assert_eq!(CredentialFlags::try_from(6), Err(Status::CRED_ERR));
    for (bits, phase) in [
        (0x4000, PasswordPhase::Preliminary),
        (0x2000, PasswordPhase::Update),
    ] {
        let flags = PasswordFlags::try_from(bits | 0x8020).unwrap();
        assert!(flags.silent() && flags.expired_only() && flags.unknown_bits() == 0);
        assert_eq!(flags.phase(), phase);
        println!("phase {bits} {} {}", bits | 0x20, flags.bits());
    }
    assert_eq!(PasswordFlags::try_from(0x6000), Err(Status::SERVICE_ERR));
}

fn main() {
    require_helpers();
    layout::<c_int>("int");
    layout::<c_char>("char");
    layout::<*mut c_void>("handle");
    layout::<*mut *const c_char>("argv");
    layout::<Entry>("entry");
    layout::<Cleanup>("cleanup");
    layout::<Conversation>("conversation");
    macro_rules! fields {
        ($label:literal, $t:ty, $a:ident, $b:ident) => {
            println!(
                "{} {} {} {} {}",
                $label,
                size_of::<$t>(),
                align_of::<$t>(),
                offset_of!($t, $a),
                offset_of!($t, $b)
            );
        };
    }
    fields!("pam_message", Message, style, message);
    fields!("pam_response", Response, response, code);
    fields!("pam_conv", Conv, callback, data);
    println!("char_signed {}", u8::from(c_char::MIN != 0));
    for status in [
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
    ] {
        println!("status {}", status.code());
    }
    let [service, user, tty, host, conv, token, old, requester, display] = ITEMS;
    println!("items {service} {user} {tty} {host} {conv} {token} {old} {requester} {display}");
    let [off, on, error, info] = STYLES;
    println!("styles {off} {on} {error} {info}");
    println!("batch {PAM_MAX_NUM_MSG} {PAM_MAX_MSG_SIZE}");
    println!("cleanup 536870912 1073741824");
    flags();
}
