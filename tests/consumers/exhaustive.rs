// SPDX-License-Identifier: MIT OR Apache-2.0

use renamed::{
    ConversationError, CredentialOperation, Echo, EnvError, Error, Message, MessageOutcome,
    PasswordError, PasswordPhase, PromptOutcome, Status, TokenAcquisition, TokenError,
    UserAcquisition,
};
use std::ffi::{CStr, CString};

pub const fn flag_accessors(
    auth: renamed::AuthFlags,
    account: renamed::AccountFlags,
    session: renamed::SessionFlags,
    cred: renamed::CredentialFlags,
    password: renamed::PasswordFlags,
) {
    let _: (i32, i32, bool) = (auth.bits(), auth.unknown_bits(), auth.silent());
    let _: (i32, i32, bool) = (account.bits(), account.unknown_bits(), account.silent());
    let _: (i32, i32, bool) = (session.bits(), session.unknown_bits(), session.silent());
    let _: (i32, i32, bool) = (cred.bits(), cred.unknown_bits(), cred.silent());
    let _: (i32, i32, bool) = (password.bits(), password.unknown_bits(), password.silent());
    let _: bool = auth.disallow_null_token();
    let _: bool = account.disallow_null_token();
    let _: CredentialOperation = cred.operation();
    let _: PasswordPhase = password.phase();
    let _: bool = password.expired_only();
}

pub fn credential_operation(value: CredentialOperation) {
    match value {
        CredentialOperation::Establish
        | CredentialOperation::Delete
        | CredentialOperation::Reinitialize
        | CredentialOperation::Refresh => {}
    }
}

pub fn password_phase(value: PasswordPhase) {
    match value {
        PasswordPhase::Preliminary | PasswordPhase::Update => {}
    }
}

pub fn user_acquisition(value: UserAcquisition) {
    let _: fn(CString) -> UserAcquisition = UserAcquisition::Name;
    match value {
        UserAcquisition::Name(_) | UserAcquisition::Silent | UserAcquisition::Pending => {}
    }
}

pub fn message_outcome(value: MessageOutcome) {
    match value {
        MessageOutcome::Accepted | MessageOutcome::Silent | MessageOutcome::Pending => {}
    }
}

pub fn env_error(value: EnvError) {
    let _: fn(Error) -> EnvError = EnvError::Native;
    match value {
        EnvError::InvalidName | EnvError::Buffer | EnvError::Native(_) => {}
    }
}

pub fn error(value: Error) {
    use std::ffi::c_int;

    let _: fn(Status) -> Error = Error::Pam;
    let _: fn(c_int) -> Error = Error::UnknownStatus;
    match value {
        Error::Pam(_) | Error::UnknownStatus(_) | Error::InvalidOutput => {}
    }
}

pub fn echo(value: Echo) {
    match value {
        Echo::On | Echo::Off => {}
    }
}

pub fn message<'a>(value: Message<'a>) {
    let _: fn(&'a CStr) -> Message<'a> = Message::Info;
    let _: fn(&'a CStr) -> Message<'a> = Message::Error;
    let _: fn(&'a CStr) -> Message<'a> = Message::EchoOn;
    let _: fn(&'a CStr) -> Message<'a> = Message::EchoOff;
    match value {
        Message::Info(_) | Message::Error(_) | Message::EchoOn(_) | Message::EchoOff(_) => {}
    }
}

pub fn prompt_outcome<T>(value: PromptOutcome<T>) {
    let _: fn(T) -> PromptOutcome<T> = PromptOutcome::Reply;
    match value {
        PromptOutcome::Reply(_) | PromptOutcome::Silent | PromptOutcome::Pending => {}
    }
}

pub fn conversation_error(value: ConversationError) {
    let _: fn(Error) -> ConversationError = ConversationError::Access;
    match value {
        ConversationError::InvalidCount
        | ConversationError::InvalidResponse
        | ConversationError::Access(_) => {}
    }
}

pub fn token_acquisition<T>(value: TokenAcquisition<T>) {
    let _: fn(T) -> TokenAcquisition<T> = TokenAcquisition::Available;
    match value {
        TokenAcquisition::Available(_) | TokenAcquisition::Silent => {}
    }
}

pub fn token_error(value: TokenError) {
    let _: fn(Error) -> TokenError = TokenError::Access;
    match value {
        TokenError::WrongCallback | TokenError::Access(_) => {}
    }
}

pub fn password_error(value: PasswordError) {
    let _: fn(Error) -> PasswordError = PasswordError::Access;
    match value {
        PasswordError::WrongPhase | PasswordError::Access(_) => {}
    }
}
