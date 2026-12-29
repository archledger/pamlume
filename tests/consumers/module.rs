// SPDX-License-Identifier: MIT OR Apache-2.0
// The runner registers groups after these implementations. Each operation
// reports its own flag interpretation before returning its result.

use pamlume::{
    Account, AccountFlags, Arguments, AuthFlags, AuthToken, Authentication, Context,
    ConversationError, DiagnosticLevel, DisplaySink, Echo, EnvError, Error, Message,
    MessageOutcome, NewPassword, OldPassword, Password, PasswordError, PasswordFlags,
    PromptOutcome, Session, SessionFlags, Status, TokenAcquisition, TokenError, UserAcquisition,
    UserSource,
};

mod fixture;
use fixture::event;

pub struct Probe;

impl Authentication for Probe {
    fn authenticate(ctx: &mut Context<'_>, f: AuthFlags, args: Arguments<'_>) -> Status {
        let detail = i32::from(f.disallow_null_token());
        event(ctx, args, 0, f.bits(), f.unknown_bits(), f.silent(), detail)
    }

    fn set_credentials(
        ctx: &mut Context<'_>,
        f: pamlume::CredentialFlags,
        args: Arguments<'_>,
    ) -> Status {
        use pamlume::CredentialOperation;
        let detail = match f.operation() {
            CredentialOperation::Establish => 1,
            CredentialOperation::Delete => 2,
            CredentialOperation::Reinitialize => 3,
            CredentialOperation::Refresh => 4,
        };
        event(ctx, args, 1, f.bits(), f.unknown_bits(), f.silent(), detail)
    }
}

impl Account for Probe {
    fn check_account(ctx: &mut Context<'_>, f: AccountFlags, args: Arguments<'_>) -> Status {
        let detail = i32::from(f.disallow_null_token());
        event(ctx, args, 2, f.bits(), f.unknown_bits(), f.silent(), detail)
    }
}

impl Session for Probe {
    fn open_session(ctx: &mut Context<'_>, f: SessionFlags, args: Arguments<'_>) -> Status {
        event(ctx, args, 3, f.bits(), f.unknown_bits(), f.silent(), 0)
    }

    fn close_session(ctx: &mut Context<'_>, f: SessionFlags, args: Arguments<'_>) -> Status {
        event(ctx, args, 4, f.bits(), f.unknown_bits(), f.silent(), 0)
    }
}

impl Password for Probe {
    fn change_token(ctx: &mut Context<'_>, f: PasswordFlags, args: Arguments<'_>) -> Status {
        use pamlume::PasswordPhase;
        let phase = match f.phase() {
            PasswordPhase::Preliminary => 1,
            PasswordPhase::Update => 2,
        };
        let detail = phase + 4 * i32::from(f.expired_only());
        event(ctx, args, 5, f.bits(), f.unknown_bits(), f.silent(), detail)
    }
}
