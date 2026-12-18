// SPDX-License-Identifier: MIT

mod request;
mod response;
mod socket_id;
pub mod tcp_info;

pub mod attributes;

pub use self::tcp_info::{
    TcpCongestionState, TcpDeliveryRateFlags, TcpEcnOptions, TcpInfo,
    TcpInfoOptions, TcpWindowScale, TCP_INFO_BASE_LEN, TCP_INFO_CURRENT_LEN,
    TCP_INFO_HISTORICAL_LEN,
};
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
