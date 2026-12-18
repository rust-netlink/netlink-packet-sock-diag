// SPDX-License-Identifier: MIT

mod request;
pub mod request_attributes;
mod response;
mod socket_id;
pub mod tcp_info;

pub mod attributes;

pub use self::request_attributes::{
    InetDiagBpfStorageRequest, InetDiagBpfStorageRequestValue,
    InetDiagBpfStorages, InetDiagBytecode, InetDiagRequestAttribute,
    InetDiagRequestAttributeValue,
};
pub use self::tcp_info::{
    TcpCongestionState, TcpDeliveryRateFlags, TcpEcnOptions, TcpInfo,
    TcpInfoOptions, TcpWindowScale, TCP_INFO_BASE_LEN, TCP_INFO_CURRENT_LEN,
    TCP_INFO_HISTORICAL_LEN,
};
pub use self::{
    attributes::{
        InetDiagAttribute, InetDiagAttributeValue, InetDiagSkBpfStorage,
        InetDiagSkBpfStorageAttribute, InetDiagSkBpfStorageAttributeValue,
        InetDiagSkBpfStorageEntry, InetDiagSkBpfStorageEntryValue,
        InetDiagSkBpfStorages, InetDiagSocketExtendedOptionFlags,
        InetDiagSocketOptionFlags, InetDiagSocketOptions,
        InetSkBpfStorageValue, InetUlpInfo, InetUlpInfoAttribute,
        InetUlpInfoAttributeValue, InetUlpMptcpInfo, InetUlpTlsInfo,
    },
    request::{ExtensionFlags, InetRequest, RawProtocol, StateFlags},
    response::{InetResponse, InetResponseHeader, Timer},
    socket_id::{SocketCookie, SocketId, SocketIdV4, SocketIdV6, NO_COOKIE},
};
pub use crate::types::{AddressFamily, NlaFlags, ShutdownFlags, SocketState};
pub use netlink_packet_core::IpProtocol;

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
