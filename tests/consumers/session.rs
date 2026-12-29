// SPDX-License-Identifier: MIT OR Apache-2.0
// Isolated test input only. This consumer has no other service traits.

extern crate renamed;
use renamed::{
    Arguments, AuthToken, Context, ConversationError, DiagnosticLevel, DisplaySink, Echo, EnvError,
    Error, Message, MessageOutcome, NewPassword, OldPassword, PasswordError, PromptOutcome,
    Session, SessionFlags, Status, TokenAcquisition, TokenError, UserAcquisition, UserSource,
};

mod fixture;
use fixture::event;

struct Probe;

impl Session for Probe {
    fn open_session(ctx: &mut Context<'_>, f: SessionFlags, args: Arguments<'_>) -> Status {
        event(ctx, args, 3, f.bits(), f.unknown_bits(), f.silent(), 0)
    }

    fn close_session(ctx: &mut Context<'_>, f: SessionFlags, args: Arguments<'_>) -> Status {
        event(ctx, args, 4, f.bits(), f.unknown_bits(), f.silent(), 0)
    }
}

pub const VALUE: () = ();

pub mod registration {
    #![no_implicit_prelude]

    // Caller names must not turn generated parameter patterns into constants.
    pub use super::VALUE as argc;
    pub use super::VALUE as argv;
    pub use super::VALUE as dispatch;
    pub use super::VALUE as flags;
    pub use super::VALUE as handle;

    mod core {}
    mod std {}
    mod pamlume {}
    mod __private {}
    mod __pamlume {
        pub(super) use super::super::Probe;
    }

    crate::renamed::export_module!(__pamlume::Probe: Session,);
}
