// SPDX-License-Identifier: MIT

mod request;
mod response;

/// Unix-domain sock-diag response attributes.
pub mod attributes;

pub use self::{
    attributes::{UnixDiagAttribute, UnixDiagAttributeValue},
    request::{ShowFlags, StateFlags, UnixRequest},
    response::{UnixResponse, UnixResponseHeader},
};
pub use crate::types::{NlaFlags, ShutdownFlags, SocketKind, SocketState};

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
