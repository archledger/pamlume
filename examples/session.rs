// SPDX-License-Identifier: GPL-3.0-or-later
//! Refuse to open or close a session during a simulated outage.

use pamlume::{export_module, Arguments, Context, Session, SessionFlags, Status};

struct Outage;

impl Session for Outage {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::SESSION_ERR
    }
}

export_module!(Outage: Session);
