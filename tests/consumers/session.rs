// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated test input only. This consumer has no other service traits.

extern crate renamed;
use renamed::{Arguments, Context, Session, SessionFlags, Status};

struct Probe;

impl Session for Probe {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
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
