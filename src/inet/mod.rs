// SPDX-License-Identifier: MIT

mod request;
mod response;
mod socket_id;

pub mod attributes;

pub use self::{
    attributes::{InetDiagAttribute, InetDiagAttributeValue},
    request::{ExtensionFlags, InetRequest, StateFlags},
    response::{InetResponse, InetResponseHeader, Timer},
    socket_id::{SocketCookie, SocketId, SocketIdV4, SocketIdV6, NO_COOKIE},
};
pub use crate::types::{AddressFamily, NlaFlags, ShutdownFlags, SocketState};
pub use netlink_packet_core::IpProtocol;

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
