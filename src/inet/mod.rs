// SPDX-License-Identifier: MIT

mod request;
mod response;
mod socket_id;

pub mod nlas;

pub use self::{
    request::{ExtensionFlags, InetRequest, StateFlags},
    response::{InetResponse, InetResponseHeader, Timer},
    socket_id::SocketId,
};

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
