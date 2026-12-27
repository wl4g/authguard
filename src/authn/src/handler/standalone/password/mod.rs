//! Standalone password and RFC 6238 TOTP protocol implementation.

#[path = "password.rs"]
mod implementation;
pub(crate) mod registration;
pub(crate) mod totp;

pub(crate) use implementation::PasswordStandaloneHandler;

pub(crate) const TOTP_CHALLENGE_PATH: &str = "/auth/totp/enroll/challenge";
pub(crate) const TOTP_VERIFY_PATH: &str = "/auth/totp/enroll/verify";
