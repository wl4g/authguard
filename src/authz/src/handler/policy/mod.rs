//! Administration of versioned authorization policies.

#[path = "policy.rs"]
mod management;

pub use management::{
    AuthorizationStatus, AuthorizeRequest, AuthorizeResponse, PolicyHandler, PolicyHandlerError,
};
