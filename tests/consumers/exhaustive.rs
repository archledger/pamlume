// SPDX-License-Identifier: GPL-3.0-or-later

use renamed::{
    ConversationError, CredentialOperation, Echo, EnvError, Error, Message, MessageOutcome,
    PasswordError, PasswordPhase, PromptOutcome, TokenAcquisition, TokenError, UserAcquisition,
};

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
    match value {
        EnvError::InvalidName | EnvError::Buffer | EnvError::Native(_) => {}
    }
}

pub fn error(value: Error) {
    match value {
        Error::Pam(_) | Error::UnknownStatus(_) | Error::InvalidOutput => {}
    }
}

pub fn echo(value: Echo) {
    match value {
        Echo::On | Echo::Off => {}
    }
}

pub fn message(value: Message<'_>) {
    match value {
        Message::Info(_) | Message::Error(_) | Message::EchoOn(_) | Message::EchoOff(_) => {}
    }
}

pub fn prompt_outcome<T>(value: PromptOutcome<T>) {
    match value {
        PromptOutcome::Reply(_) | PromptOutcome::Silent | PromptOutcome::Pending => {}
    }
}

pub fn conversation_error(value: ConversationError) {
    match value {
        ConversationError::InvalidCount
        | ConversationError::InvalidResponse
        | ConversationError::Access(_) => {}
    }
}

pub fn token_acquisition<T>(value: TokenAcquisition<T>) {
    match value {
        TokenAcquisition::Available(_) | TokenAcquisition::Silent => {}
    }
}

pub fn token_error(value: TokenError) {
    match value {
        TokenError::WrongCallback | TokenError::Access(_) => {}
    }
}

pub fn password_error(value: PasswordError) {
    match value {
        PasswordError::WrongPhase | PasswordError::Access(_) => {}
    }
}
