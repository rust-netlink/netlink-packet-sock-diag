// SPDX-License-Identifier: MIT

use std::{convert::TryFrom, mem::size_of};

use bitflags::bitflags;
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeErrorKind, ErrorContext,
    IpProtocol, NlasIterator, Parseable, ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    inet::{
        request_attributes::InetDiagRequestAttribute,
        socket_id::SocketIdBuffer, SocketId,
    },
    types::AddressFamily,
};

use netlink_packet_core::{append_bytes, EncodeError};

const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;

const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_VEGASINFO: u16 = 3;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_TOS: u16 = 5;
const INET_DIAG_TCLASS: u16 = 6;
const INET_DIAG_SKMEMINFO: u16 = 7;
const INET_DIAG_SHUTDOWN: u16 = 8;

const TCP_ESTABLISHED: u8 = 1;
const TCP_SYN_SENT: u8 = 2;
const TCP_SYN_RECV: u8 = 3;
const TCP_FIN_WAIT1: u8 = 4;
const TCP_FIN_WAIT2: u8 = 5;
const TCP_TIME_WAIT: u8 = 6;
const TCP_CLOSE: u8 = 7;
const TCP_CLOSE_WAIT: u8 = 8;
const TCP_LAST_ACK: u8 = 9;
const TCP_LISTEN: u8 = 10;
const TCP_CLOSING: u8 = 11;
const TCP_NEW_SYN_RECV: u8 = 12;
const TCP_BOUND_INACTIVE: u8 = 13;

/// The `sdiag_raw_protocol` byte in `inet_diag_req_raw`.
///
/// The UAPI reuses `inet_diag_req_v2.pad` for this field. Zero is the
/// normal padding value and is retained as [`RawProtocol::NONE`]; nonzero
/// protocol numbers map back to [`RawProtocol::as_ip_protocol`].
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct RawProtocol(u8);

impl RawProtocol {
    /// Normal zero-padding value.
    pub const NONE: Self = Self(0);

    /// Construct from the exact wire byte.
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Return the exact wire byte.
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Interpret a nonzero raw protocol byte as an [`IpProtocol`].
    pub fn as_ip_protocol(self) -> Option<IpProtocol> {
        if self.0 == 0 {
            None
        } else {
            match IpProtocol::from(self.0) {
                IpProtocol::Hopopts => None,
                protocol => Some(protocol),
            }
        }
    }
}

impl From<u8> for RawProtocol {
    fn from(raw: u8) -> Self {
        Self::new(raw)
    }
}

impl From<RawProtocol> for u8 {
    fn from(protocol: RawProtocol) -> Self {
        protocol.as_u8()
    }
}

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
pub(crate) struct InetRequestBuffer {
    family: u8,
    protocol: u8,
    extensions: u8,
    raw_protocol: u8,
    states: u32,
    socket_id: [u8; size_of::<SocketIdBuffer>()],
}

const INET_REQUEST_HEADER_LEN: usize = size_of::<InetRequestBuffer>();

/// A request for IPv4 and IPv6 sockets.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetRequest {
    /// The IP protocol queried by this request.
    ///
    /// The fixed request header carries only one byte. Protocols above 255
    /// such as MPTCP use `INET_DIAG_REQ_PROTOCOL` in the appended attributes.
    pub protocol: IpProtocol,
    /// Set of flags defining what kind of extended information to
    /// report. Each requested kind of information is reported back as
    /// a netlink attribute.
    pub extensions: ExtensionFlags,
    /// Bitmask that defines a filter of TCP socket states
    pub states: StateFlags,
    /// Direct underlying protocol for `IPPROTO_RAW` sockets; also retains any
    /// nonzero value found in the UAPI's reused `pad` byte.
    pub raw_protocol: RawProtocol,
    /// A socket ID object that is used in dump requests, in queries
    /// about individual sockets, and is reported back in each
    /// response.
    ///
    /// Unlike UNIX domain sockets, IPv4 and IPv6 sockets are
    /// identified using addresses and ports.
    pub socket_id: SocketId,
    /// Attributes appended after the fixed `inet_diag_req_v2` header.
    pub attributes: Vec<InetDiagRequestAttribute>,
}

impl InetRequest {
    /// Construct a TCP dump request for `socket_id`.
    pub fn new(socket_id: SocketId) -> Self {
        Self {
            protocol: IpProtocol::Tcp,
            extensions: ExtensionFlags::empty(),
            states: StateFlags::empty(),
            raw_protocol: RawProtocol::NONE,
            socket_id,
            attributes: Vec::new(),
        }
    }

    /// Return the address family encoded by [`InetRequest::socket_id`].
    pub const fn family(&self) -> AddressFamily {
        self.socket_id.family()
    }

    /// Set the requested IP protocol.
    pub fn with_protocol(mut self, protocol: IpProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the requested diagnostic extensions.
    pub fn with_extensions(mut self, extensions: ExtensionFlags) -> Self {
        self.extensions = extensions;
        self
    }

    /// Set the socket-state filter mask.
    pub fn with_states(mut self, states: StateFlags) -> Self {
        self.states = states;
        self
    }

    /// Set the raw-socket underlying protocol byte.
    pub fn with_raw_protocol(mut self, raw_protocol: RawProtocol) -> Self {
        self.raw_protocol = raw_protocol;
        self
    }

    /// Replace all attributes appended after the fixed request header.
    pub fn with_attributes(
        mut self,
        attributes: Vec<InetDiagRequestAttribute>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// Append one attribute after the fixed request header.
    pub fn push_attribute(
        mut self,
        attribute: InetDiagRequestAttribute,
    ) -> Self {
        self.attributes.push(attribute);
        self
    }
}

impl Default for InetRequest {
    fn default() -> Self {
        Self::new(SocketId::v4_dump())
    }
}

bitflags! {
    /// Bitmask that defines a filter of TCP socket states
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    pub struct StateFlags: u32 {
        /// (server and client) represents an open connection,
        /// data received can be delivered to the user. The normal
        /// state for the data transfer phase of the connection.
        const ESTABLISHED = 1 << TCP_ESTABLISHED ;
        /// (client) represents waiting for a matching connection
        /// request after having sent a connection request.
        const SYN_SENT = 1 <<TCP_SYN_SENT ;
        /// (server) represents waiting for a confirming connection
        /// request acknowledgment after having both received and sent
        /// a connection request.
        const SYN_RECV = 1 << TCP_SYN_RECV ;
        /// (both server and client) represents waiting for a
        /// connection termination request from the remote TCP, or an
        /// acknowledgment of the connection termination request
        /// previously sent.
        const FIN_WAIT1 = 1 << TCP_FIN_WAIT1 ;
        /// (both server and client) represents waiting for a
        /// connection termination request from the remote TCP.
        const FIN_WAIT2 = 1 << TCP_FIN_WAIT2 ;
        /// (either server or client) represents waiting for enough
        /// time to pass to be sure the remote TCP received the
        /// acknowledgment of its connection termination request.
        const TIME_WAIT = 1 << TCP_TIME_WAIT ;
        /// (both server and client) represents no connection state at
        /// all.
        const CLOSE = 1 << TCP_CLOSE ;
        /// (both server and client) represents waiting for a
        /// connection termination request from the local user.
        const CLOSE_WAIT = 1 << TCP_CLOSE_WAIT ;
        /// (both server and client) represents waiting for an
        /// acknowledgment of the connection termination request
        /// previously sent to the remote TCP (which includes an
        /// acknowledgment of its connection termination request).
        const LAST_ACK = 1 << TCP_LAST_ACK ;
        /// (server) represents waiting for a connection request from
        /// any remote TCP and port.
        const LISTEN = 1 << TCP_LISTEN ;
        /// (both server and client) represents waiting for a
        /// connection termination request acknowledgment from the
        /// remote TCP.
        const CLOSING = 1 << TCP_CLOSING ;
        /// A received connection request that has not yet completed.
        const NEW_SYN_RECV = 1 << TCP_NEW_SYN_RECV;
        /// A bound inet socket that is neither connected nor listening.
        const BOUND_INACTIVE = 1 << TCP_BOUND_INACTIVE;
    }
}

bitflags! {
    /// This is a set of flags defining what kind of extended
    /// information to report.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    pub struct ExtensionFlags: u8 {
        /// Request `INET_DIAG_MEMINFO`.
        const MEMINFO = 1 << (INET_DIAG_MEMINFO - 1);
        /// Request `INET_DIAG_INFO` (`tcp_info`, `sctp_info`, or
        /// `mptcp_info`).
        const INFO = 1 << (INET_DIAG_INFO - 1);
        /// Request `INET_DIAG_VEGASINFO`, `INET_DIAG_DCTCPINFO`, or
        /// `INET_DIAG_BBRINFO`.
        const VEGASINFO = 1 << (INET_DIAG_VEGASINFO - 1);
        /// Request `INET_DIAG_CONG`.
        const CONG = 1 << (INET_DIAG_CONG - 1);
        /// Request `INET_DIAG_TOS`.
        const TOS = 1 << (INET_DIAG_TOS - 1);
        /// Request `INET_DIAG_TCLASS` or `INET_DIAG_CLASS_ID`.
        const TCLASS = 1 << (INET_DIAG_TCLASS - 1);
        /// Request `INET_DIAG_SKMEMINFO`.
        const SKMEMINFO = 1 << (INET_DIAG_SKMEMINFO - 1);
        /// Request `INET_DIAG_SHUTDOWN`.
        const SHUTDOWN = 1 << (INET_DIAG_SHUTDOWN - 1);
    }
}

impl Parseable<[u8]> for InetRequest {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, attributes_payload) =
            InetRequestBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    INET_REQUEST_HEADER_LEN,
                )
            })?;

        let family = AddressFamily::from(raw.family);
        if family != AddressFamily::Inet && family != AddressFamily::Inet6 {
            return Err(format!(
                "unsupported inet address family {family}: expected AF_INET \
                 ({AF_INET}) or AF_INET6 ({AF_INET6})"
            )
            .into());
        }

        let err = "invalid socket_id value";
        let socket_id =
            SocketId::parse_with_param(raw.socket_id.as_bytes(), raw.family)
                .context(err)?;
        let mut attributes = Vec::new();
        for nla in NlasIterator::new(attributes_payload)? {
            attributes.push(
                InetDiagRequestAttribute::parse(&nla)
                    .context("failed to parse inet request attributes")?,
            );
        }

        Ok(Self {
            protocol: IpProtocol::from(raw.protocol),
            extensions: ExtensionFlags::from_bits_retain(raw.extensions),
            states: StateFlags::from_bits_retain(raw.states),
            raw_protocol: RawProtocol::new(raw.raw_protocol),
            socket_id,
            attributes,
        })
    }
}

impl TryFrom<&InetRequest> for InetRequestBuffer {
    type Error = EncodeError;

    fn try_from(value: &InetRequest) -> Result<Self, Self::Error> {
        let protocol = u8::try_from(value.protocol).map_err(|_| {
            EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "protocol {} cannot be encoded in the one-byte request header",
                    i32::from(value.protocol)
                ),
            )
        })?;
        let mut socket_id = [0u8; size_of::<SocketIdBuffer>()];
        socket_id
            .copy_from_slice(SocketIdBuffer::from(&value.socket_id).as_bytes());
        Ok(Self {
            family: value.family().into(),
            protocol,
            extensions: value.extensions.bits(),
            raw_protocol: value.raw_protocol.as_u8(),
            states: value.states.bits(),
            socket_id,
        })
    }
}

impl Emitable for InetRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = InetRequestBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}
