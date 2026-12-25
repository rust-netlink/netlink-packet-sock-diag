// SPDX-License-Identifier: MIT

mod attributes;
mod mptcp_info;
mod request;
mod request_attributes;
mod response;
mod sctp_info;
mod socket_id;
mod tcp_info;

pub use self::{
    attributes::{
        InetDiagAddressList, InetDiagAttribute, InetDiagAttributeValue,
        InetDiagBbrInfo, InetDiagDctcpInfo, InetDiagMd5Sig,
        InetDiagMd5Signatures, InetDiagSkBpfStorage,
        InetDiagSkBpfStorageAttribute, InetDiagSkBpfStorageAttributeValue,
        InetDiagSkBpfStorageEntry, InetDiagSkBpfStorageEntryValue,
        InetDiagSkBpfStorages, InetDiagSkV6Only, InetDiagSocketAddress,
        InetDiagSocketExtendedOptionFlags, InetDiagSocketOptionFlags,
        InetDiagSocketOptions, InetDiagVegasInfo, InetSkBpfStorageValue,
        InetTlsCipher, InetTlsConfig, InetTlsVersion, InetUlpInfo,
        InetUlpInfoAttribute, InetUlpInfoAttributeValue, InetUlpMptcpAttribute,
        InetUlpMptcpAttributeValue, InetUlpMptcpInfo, InetUlpTlsAttribute,
        InetUlpTlsAttributeValue, InetUlpTlsInfo, LegacyMemInfo, MemInfo,
        MptcpSubflowFlags,
    },
    mptcp_info::{MptcpInfo, MptcpInfoFlags},
    request::{ExtensionFlags, InetRequest, RawProtocol, StateFlags},
    request_attributes::{
        InetDiagBpfStorageRequest, InetDiagBpfStorageRequestValue,
        InetDiagBpfStorages, InetDiagBytecode, InetDiagRequestAttribute,
        InetDiagRequestAttributeValue,
    },
    response::{InetResponse, InetResponseHeader, Timer},
    sctp_info::{
        SctpAssociationState, SctpInfo, SctpPeerCapabilities, SctpSackFlags,
        SctpSocketType, SctpTransportState,
    },
    socket_id::{SocketId, SocketIdV4, SocketIdV6},
    tcp_info::{
        TcpCongestionState, TcpDeliveryRateFlags, TcpEcnOptions, TcpInfo,
        TcpInfoOptions, TcpWindowScale,
    },
};
pub use crate::types::{
    AddressFamily, NlaFlags, ShutdownFlags, SocketCookie, SocketState,
};
pub use netlink_packet_core::IpProtocol;

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
