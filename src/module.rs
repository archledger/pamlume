// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AccountFlags, Arguments, AuthFlags, Context, CredentialFlags, PasswordFlags, SessionFlags,
    Status,
};

/// Authentication and credential management.
#[diagnostic::on_unimplemented(
    note = "`Authentication` requires `authenticate` and `set_credentials`",
    note = "use `fn(&mut Context<'_>, AuthFlags, Arguments<'_>) -> Status` for `authenticate` \
            and change the flags to `CredentialFlags` for `set_credentials`"
)]
pub trait Authentication {
    /// Return the authentication result for `pam_sm_authenticate`.
    fn authenticate(ctx: &mut Context<'_>, flags: AuthFlags, args: Arguments<'_>) -> Status;

    /// Perform the single [`CredentialFlags::operation`] requested by `pam_sm_setcred`.
    fn set_credentials(
        ctx: &mut Context<'_>,
        flags: CredentialFlags,
        args: Arguments<'_>,
    ) -> Status;
}

/// Account management.
#[diagnostic::on_unimplemented(
    note = "`Account` requires `check_account`",
    note = "use `fn(&mut Context<'_>, AccountFlags, Arguments<'_>) -> Status`"
)]
pub trait Account {
    /// Check account eligibility for `pam_sm_acct_mgmt`.
    fn check_account(ctx: &mut Context<'_>, flags: AccountFlags, args: Arguments<'_>) -> Status;
}

/// Session management.
#[diagnostic::on_unimplemented(
    note = "`Session` requires `open_session` and `close_session`",
    note = "use `fn(&mut Context<'_>, SessionFlags, Arguments<'_>) -> Status` for both callbacks"
)]
pub trait Session {
    /// Set up the session for `pam_sm_open_session`.
    fn open_session(ctx: &mut Context<'_>, flags: SessionFlags, args: Arguments<'_>) -> Status;

    /// Release session resources for `pam_sm_close_session`.
    fn close_session(ctx: &mut Context<'_>, flags: SessionFlags, args: Arguments<'_>) -> Status;
}

/// Authentication token management.
#[diagnostic::on_unimplemented(
    note = "`Password` requires `change_token`",
    note = "use `fn(&mut Context<'_>, PasswordFlags, Arguments<'_>) -> Status`"
)]
pub trait Password {
    /// Handle only the [`PasswordFlags::phase`] requested by `pam_sm_chauthtok`.
    fn change_token(ctx: &mut Context<'_>, flags: PasswordFlags, args: Arguments<'_>) -> Status;
}

/// Export selected Linux-PAM service groups from a consumer `cdylib`.
///
/// Invoke once at module scope. Put `:` after the module type and separate
/// group names with commas, as in `export_module!(Module: Account, Session);`.
/// The module type can be a path such as `crate::Module`. Write `Account`
/// in the group list even if your `impl` uses `pamlume::Account`.
/// List one or more of [`Authentication`], [`Account`], [`Session`] and [`Password`]
/// in any order, each at most once. A trailing comma is optional.
/// Implement every required callback of each selected trait for the module type.
///
/// # Examples
///
/// ```no_run
/// use pamlume::{export_module, Account, AccountFlags, Arguments, Context, Status};
///
/// struct Deny;
/// impl Account for Deny {
///     fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
///         Status::PERM_DENIED
///     }
/// }
/// export_module!(Deny: Account);
/// ```
///
/// # Registration errors
///
/// `E0277` at this macro call means `Deny` has no [`Account`] implementation.
/// The compiler may include Pamlume's notes about the required callbacks
/// and their signatures. Add the `impl` block shown above.
///
/// ```compile_fail,E0277
/// struct Deny;
/// pamlume::export_module!(Deny: Account);
/// ```
///
/// Once you write an `impl`, Rust checks it against the trait. For `E0046`,
/// add the missing callback, here [`Account::check_account`].
///
/// ```compile_fail,E0046
/// struct Deny;
/// impl pamlume::Account for Deny {}
/// pamlume::export_module!(Deny: Account);
/// ```
///
/// For `E0053`, compare the parameter and return types with the trait.
/// Here, change the second parameter from `AuthFlags` to [`AccountFlags`]
/// as in the working example above.
///
/// ```compile_fail,E0053
/// # use pamlume::{Account, Arguments, AuthFlags, Context, Status};
/// # struct Deny;
/// impl Account for Deny {
///     fn check_account(_: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
///         Status::PERM_DENIED
///     }
/// }
/// ```
///
/// For `E0185`, remove `&self`. Each callback is an associated function
/// with `&mut Context<'_>` as its first parameter.
///
/// ```compile_fail,E0185
/// # use pamlume::{Account, AccountFlags, Arguments, Context, Status};
/// # struct Deny;
/// impl Account for Deny {
///     fn check_account(&self, _: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
///         Status::PERM_DENIED
///     }
/// }
/// ```
///
/// If `E0428` names a `pam_sm_*` function, check for a repeated group.
/// Both `Account` entries below generate `pam_sm_acct_mgmt`.
/// List `Account` once, as in the working example above.
///
/// ```compile_fail,E0428
/// # use pamlume::{export_module, Account, AccountFlags, Arguments, Context, Status};
/// # struct Deny;
/// # impl Account for Deny {
/// #     fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
/// #         Status::PERM_DENIED
/// #     }
/// # }
/// export_module!(Deny: Account, Account);
/// ```
///
/// If `cargo build` reports a duplicate `pamlume_module_registration` symbol,
/// look for a second `export_module!` call in the same `cdylib`. Check nested
/// Rust modules even if they register disjoint groups.
/// `cargo check` can miss this collision because it skips code generation.
/// Combine the groups in one call, as in `export_module!(Module: Account, Session);`.
///
/// # Safety
///
/// Reserve the selected `pam_sm_*` names and `pamlume_module_registration`
/// for this invocation. Check for collisions across the final linked library,
/// including native dependencies. The marker detects a second registration
/// even in another Rust module with disjoint groups. If the caller has a
/// Rust module named `pamlume_module_registration`, qualify its path with
/// `self::` or `crate::` in the type argument.
///
/// The generated `unsafe extern "C"` functions require the [native caller
/// guarantees](crate#native-caller-requirements). Only dispatch validates
/// inputs, calls handlers and contains ordinary Rust unwinds.
#[macro_export]
macro_rules! export_module {
    ($module:ty: $($group:ident),+ $(,)?) => {
        const _: () = {
            // Resolve the type at the call site, but keep caller constants out
            // of parameter patterns in the generated functions.
            impl pamlume_module_registration::Registration for () {
                type Handler = $module;
            }

            mod pamlume_module_registration {
                // SAFETY: Each consumer reserves this symbol for its sole registration.
                #[unsafe(export_name = "pamlume_module_registration")]
                static REGISTRATION: $crate::__private::c_int = 0;

                pub(super) trait Registration {
                    type Handler;
                }

                type Handler = <() as Registration>::Handler;

                macro_rules! group {
                    (@entry $symbol:ident, $method:ident) => {
                        // Check every generated export against the callback type
                        // verified independently in tests/native/abi.c.
                        const _: unsafe extern "C" fn(
                            *mut $crate::__private::c_void,
                            $crate::__private::c_int,
                            $crate::__private::c_int,
                            *mut *const $crate::__private::c_char,
                        ) -> $crate::__private::c_int = $symbol;

                        /// # Safety
                        /// The caller provides exclusive use of a live PAM handle
                        /// and stable, readable arguments for the duration of the call.
                        // SAFETY: The consumer reserves each selected Linux-PAM symbol.
                        #[unsafe(no_mangle)]
                        unsafe extern "C" fn $symbol(
                            handle: *mut $crate::__private::c_void,
                            flags: $crate::__private::c_int,
                            argc: $crate::__private::c_int,
                            argv: *mut *const $crate::__private::c_char,
                        ) -> $crate::__private::c_int {
                            // SAFETY: The entry and bridge have identical input requirements.
                            unsafe { $crate::__private::$method::<Handler>(handle, flags, argc, argv) }
                        }
                    };
                    (Authentication) => {
                        group!(@entry pam_sm_authenticate, authenticate);
                        group!(@entry pam_sm_setcred, set_credentials);
                    };
                    (Account) => {
                        group!(@entry pam_sm_acct_mgmt, check_account);
                    };
                    (Session) => {
                        group!(@entry pam_sm_open_session, open_session);
                        group!(@entry pam_sm_close_session, close_session);
                    };
                    (Password) => {
                        group!(@entry pam_sm_chauthtok, change_token);
                    };
                    ($unknown:ident) => {
                        $crate::__private::compile_error!($crate::__private::concat!(
                            "unknown PAM service group: ", $crate::__private::stringify!($unknown)
                        ));
                    };
                }

                $(group!($group);)+
            }
        };
    };
    ($($module:ty:)?) => {
        $crate::__private::compile_error!("select at least one PAM service group");
    };
    ($module:ty $(, $group:ident)* $(,)?) => {
        $crate::__private::compile_error!(
            "use `:` after the module type, for example `export_module!(Module: Account);`"
        );
    };
    ($module:ty: $($invalid:tt)+) => {
        $crate::__private::compile_error!(
            "separate bare PAM service group names with commas, \
             as in `export_module!(Module: Account, Session);`"
        );
    };
}
