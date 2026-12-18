// SPDX-License-Identifier: MIT

mod request;
mod response;

pub mod attributes;

pub use self::{
    attributes::UnixDiagAttribute,
    request::{ShowFlags, StateFlags, UnixRequest},
    response::{UnixResponse, UnixResponseHeader},
};
pub use crate::types::{ShutdownFlags, SocketKind, SocketState};

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
