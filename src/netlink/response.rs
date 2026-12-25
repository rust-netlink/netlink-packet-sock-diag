// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    NlasIterator, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    netlink::{
        attributes::{
            Groups, MemInfo, NetlinkDiagAttribute, NetlinkDiagAttributeValue,
            RingInfo, StateFlags,
        },
        protocol::NetlinkProtocol,
    },
    types::{SocketCookie, SocketKind, SocketState},
};

const AF_NETLINK: u8 = libc::AF_NETLINK as u8;
const NETLINK_RESPONSE_HEADER_LEN: usize = size_of::<NetlinkResponseBuffer>();

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct NetlinkResponseBuffer {
    family: u8,
    kind: u8,
    protocol: u8,
    state: u8,
    portid: u32,
    dst_portid: u32,
    dst_group: u32,
    inode: u32,
    cookie: [u8; 8],
}

/// The fixed header of a netlink socket diagnostic response.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NetlinkResponseHeader {
    /// Socket type, normally `SOCK_RAW` or `SOCK_DGRAM` for netlink sockets.
    pub kind: SocketKind,
    /// Netlink protocol spoken by the socket.
    pub protocol: NetlinkProtocol,
    /// Kernel socket state (`sk_state`).
    ///
    /// The netlink UAPI names 0 `NETLINK_UNCONNECTED` and 1
    /// `NETLINK_CONNECTED`, but Linux stores the generic socket state here.
    /// Unconnected sockets commonly report `TCP_CLOSE` (7).
    pub state: SocketState,
    /// Local netlink port ID, zero for kernel sockets.
    pub portid: u32,
    /// Connected peer port ID, or zero when unconnected.
    pub dst_portid: u32,
    /// Destination multicast group number for a connected socket, or zero.
    pub dst_group: u32,
    /// Socket inode number.
    pub inode: u32,
    /// Opaque kernel socket cookie.
    pub cookie: SocketCookie,
}

impl NetlinkResponseHeader {
    /// Construct a response header with no destination port or group.
    pub const fn new(
        kind: SocketKind,
        protocol: NetlinkProtocol,
        state: SocketState,
        portid: u32,
        inode: u32,
        cookie: SocketCookie,
    ) -> Self {
        Self {
            kind,
            protocol,
            state,
            portid,
            dst_portid: 0,
            dst_group: 0,
            inode,
            cookie,
        }
    }

    /// Set the socket kind.
    pub const fn with_kind(mut self, kind: SocketKind) -> Self {
        self.kind = kind;
        self
    }

    /// Set the netlink protocol.
    pub const fn with_protocol(mut self, protocol: NetlinkProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the kernel socket state.
    pub const fn with_state(mut self, state: SocketState) -> Self {
        self.state = state;
        self
    }

    /// Set the local port ID.
    pub const fn with_portid(mut self, portid: u32) -> Self {
        self.portid = portid;
        self
    }

    /// Set the connected destination port ID.
    pub const fn with_dst_portid(mut self, dst_portid: u32) -> Self {
        self.dst_portid = dst_portid;
        self
    }

    /// Set the destination multicast group number.
    pub const fn with_dst_group(mut self, dst_group: u32) -> Self {
        self.dst_group = dst_group;
        self
    }

    /// Set the socket inode.
    pub const fn with_inode(mut self, inode: u32) -> Self {
        self.inode = inode;
        self
    }

    /// Set the opaque socket cookie.
    pub const fn with_cookie(mut self, cookie: SocketCookie) -> Self {
        self.cookie = cookie;
        self
    }
}

impl Default for NetlinkResponseHeader {
    fn default() -> Self {
        Self::new(
            SocketKind::default(),
            NetlinkProtocol::default(),
            SocketState::default(),
            0,
            0,
            SocketCookie::ZERO,
        )
    }
}

impl Parseable<[u8]> for NetlinkResponseHeader {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = NetlinkResponseBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    NETLINK_RESPONSE_HEADER_LEN,
                )
            })?;
        if raw.family != AF_NETLINK {
            return Err(format!(
                "unsupported address family {}: expected AF_NETLINK \
                 ({AF_NETLINK})",
                raw.family
            )
            .into());
        }

        Ok(Self {
            kind: SocketKind::from(raw.kind),
            protocol: NetlinkProtocol::from(raw.protocol),
            state: SocketState::from(raw.state),
            portid: raw.portid,
            dst_portid: raw.dst_portid,
            dst_group: raw.dst_group,
            inode: raw.inode,
            cookie: SocketCookie::new(raw.cookie),
        })
    }
}

impl From<&NetlinkResponseHeader> for NetlinkResponseBuffer {
    fn from(header: &NetlinkResponseHeader) -> Self {
        Self {
            family: AF_NETLINK,
            kind: header.kind.into(),
            protocol: header.protocol.as_u8(),
            state: header.state.as_u8(),
            portid: header.portid,
            dst_portid: header.dst_portid,
            dst_group: header.dst_group,
            inode: header.inode,
            cookie: header.cookie.into_bytes(),
        }
    }
}

impl Emitable for NetlinkResponseHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = NetlinkResponseBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// A decoded `AF_NETLINK` sock-diag response.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NetlinkResponse {
    /// Fixed response header.
    pub header: NetlinkResponseHeader,
    /// Attributes decoded according to the netlink response type space.
    pub attributes: Vec<NetlinkDiagAttribute>,
}

impl NetlinkResponse {
    /// Construct a response with no attributes.
    pub fn new(header: NetlinkResponseHeader) -> Self {
        Self {
            header,
            attributes: Vec::new(),
        }
    }

    /// Replace the response attributes.
    pub fn with_attributes(
        mut self,
        attributes: Vec<NetlinkDiagAttribute>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// Append one response attribute.
    pub fn push_attribute(mut self, attribute: NetlinkDiagAttribute) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Return the decoded `NETLINK_DIAG_MEMINFO` counters.
    pub fn mem_info(&self) -> Option<&MemInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let NetlinkDiagAttributeValue::MemInfo(mem_info) =
                &attribute.value
            {
                Some(mem_info)
            } else {
                None
            }
        })
    }

    /// Return the decoded `NETLINK_DIAG_GROUPS` subscription set.
    pub fn groups(&self) -> Option<&Groups> {
        self.attributes.iter().find_map(|attribute| {
            if let NetlinkDiagAttributeValue::Groups(groups) = &attribute.value
            {
                Some(groups)
            } else {
                None
            }
        })
    }

    /// Return the decoded `NETLINK_DIAG_RX_RING` configuration.
    pub fn rx_ring(&self) -> Option<&RingInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let NetlinkDiagAttributeValue::RxRing(ring_info) =
                &attribute.value
            {
                Some(ring_info)
            } else {
                None
            }
        })
    }

    /// Return the decoded `NETLINK_DIAG_TX_RING` configuration.
    pub fn tx_ring(&self) -> Option<&RingInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let NetlinkDiagAttributeValue::TxRing(ring_info) =
                &attribute.value
            {
                Some(ring_info)
            } else {
                None
            }
        })
    }

    /// Return the decoded `NETLINK_DIAG_FLAGS` state and option flags.
    pub fn state_flags(&self) -> Option<StateFlags> {
        self.attributes.iter().find_map(|attribute| {
            if let NetlinkDiagAttributeValue::Flags(state_flags) =
                &attribute.value
            {
                Some(*state_flags)
            } else {
                None
            }
        })
    }
}

impl Default for NetlinkResponse {
    fn default() -> Self {
        Self::new(NetlinkResponseHeader::default())
    }
}

impl Parseable<[u8]> for NetlinkResponse {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        if payload.len() < NETLINK_RESPONSE_HEADER_LEN {
            return Err(DecodeError::buffer_too_small(
                payload.len(),
                NETLINK_RESPONSE_HEADER_LEN,
            ));
        }

        let header = NetlinkResponseHeader::parse(
            &payload[..NETLINK_RESPONSE_HEADER_LEN],
        )
        .context("failed to parse netlink response header")?;
        let mut attributes = Vec::new();
        for nla_buf in
            NlasIterator::new(&payload[NETLINK_RESPONSE_HEADER_LEN..])?
        {
            attributes.push(
                NetlinkDiagAttribute::parse(&nla_buf)
                    .context("failed to parse netlink response attributes")?,
            );
        }
        Ok(Self { header, attributes })
    }
}

impl Emitable for NetlinkResponse {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}
