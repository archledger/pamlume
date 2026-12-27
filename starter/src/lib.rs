// SPDX-License-Identifier: MIT OR Apache-2.0
//! A session module for local tests and static inspection. Do not install it.

use pamlume::{export_module, Arguments, Context, Session, SessionFlags, Status};
use std::ffi::CStr;

struct SessionDemo;

enum Event {
    Open,
    Close,
}

fn decide(event: Event, args: &[&CStr]) -> Status {
    match (event, args) {
        // This module has no resources to release when a session ends.
        (Event::Close, _) => Status::IGNORE,
        (Event::Open, []) => Status::IGNORE,
        // PAM arguments are C strings and need not be valid UTF-8.
        (Event::Open, [arg]) if *arg == c"maintenance" => Status::SESSION_ERR,
        (Event::Open, _) => Status::SERVICE_ERR,
    }
}

impl Session for SessionDemo {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, args: Arguments<'_>) -> Status {
        decide(Event::Open, args.as_slice())
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, args: Arguments<'_>) -> Status {
        decide(Event::Close, args.as_slice())
    }
}

export_module!(SessionDemo: Session);

#[cfg(test)]
mod tests {
    use super::{decide, Event::*, Status};

    #[test]
    fn no_options_defer() {
        assert_eq!(decide(Open, &[]), Status::IGNORE);
        assert_eq!(decide(Close, &[]), Status::IGNORE);
    }

    #[test]
    fn maintenance_blocks_only_open() {
        let args = &[c"maintenance"];
        assert_eq!(decide(Open, args), Status::SESSION_ERR);
        assert_eq!(decide(Close, args), Status::IGNORE);
    }

    #[test]
    fn invalid_options_report_an_error_only_on_open() {
        for args in [
            &[c""][..],
            &[c"unknown"],
            &[c"\xff"],
            &[c"maintenance", c"maintenance"],
            &[c"maintenance", c"extra"],
        ] {
            assert_eq!(decide(Open, args), Status::SERVICE_ERR);
            assert_eq!(decide(Close, args), Status::IGNORE);
        }
    }
}
