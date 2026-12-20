# Pamlume

Pamlume is a provisional Rust library for Linux-PAM service modules. It
recognizes the 32 standard status codes and interprets flags separately for
authentication, account checks, session handling, credentials and password
changes. Callers can inspect the original bits, including unknown flags.

The baseline is Rust 1.88.0 (edition 2021), x86-64 Linux with glibc and
Linux-PAM 1.7.3. The crate has no Rust dependencies. The
[contract tests](tests/contract.rs) use synthetic integers and make no PAM
calls. See the [interface evidence](docs/evidence.md) for the sources and
validation rules.

This work is for isolated testing only. It has no production qualification.
Do not install it in a login stack.

## License

GNU General Public License version 3 or, at your option, any later version.
See [COPYING](COPYING) for the terms and warranty disclaimer.
