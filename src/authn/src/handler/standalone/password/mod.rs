//! Standalone password and RFC 6238 TOTP protocol implementation.

#[path = "password.rs"]
mod implementation;
pub(crate) mod registration;
pub(crate) mod totp;

pub(crate) use implementation::PasswordStandaloneHandler;
