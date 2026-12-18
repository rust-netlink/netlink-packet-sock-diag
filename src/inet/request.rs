// SPDX-License-Identifier: MIT

use std::{convert::TryFrom, mem::size_of};

use bitflags::bitflags;
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeErrorKind, ErrorContext,
    IpProtocol, Parseable, ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    constants::*,
    inet::{socket_id::SocketIdBuffer, SocketId},
    types::AddressFamily,
};

use netlink_packet_core::{append_bytes, EncodeError};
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
    pad: u8,
    states: u32,
    socket_id: [u8; size_of::<SocketIdBuffer>()],
}

/// A request for Ipv4 and Ipv6 sockets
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
    /// A socket ID object that is used in dump requests, in queries
    /// about individual sockets, and is reported back in each
    /// response.
    ///
    /// Unlike UNIX domain sockets, IPv4 and IPv6 sockets are
    /// identified using addresses and ports.
    pub socket_id: SocketId,
}

impl InetRequest {
    /// Construct an IPv4 TCP dump request for `socket_id`.
    pub fn new(socket_id: SocketId) -> Self {
        Self {
            protocol: IpProtocol::Tcp,
            extensions: ExtensionFlags::empty(),
            states: StateFlags::empty(),
            socket_id,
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
        const MEMINFO = 1 << (INET_DIAG_MEMINFO - 1);
        const INFO = 1 << (INET_DIAG_INFO - 1);
        const VEGASINFO = 1 << (INET_DIAG_VEGASINFO - 1);
        const CONG = 1 << (INET_DIAG_CONG - 1);
        const TOS = 1 << (INET_DIAG_TOS - 1);
        const TCLASS = 1 << (INET_DIAG_TCLASS - 1);
        const SKMEMINFO = 1 << (INET_DIAG_SKMEMINFO - 1);
        const SHUTDOWN = 1 << (INET_DIAG_SHUTDOWN - 1);
    }
}

impl Parseable<[u8]> for InetRequest {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            InetRequestBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<InetRequestBuffer>(),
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

        Ok(Self {
            protocol: IpProtocol::from(raw.protocol),
            extensions: ExtensionFlags::from_bits_retain(raw.extensions),
            states: StateFlags::from_bits_retain(raw.states),
            socket_id,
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
            pad: 0,
            states: value.states.bits(),
            socket_id,
        })
    }
}

impl Emitable for InetRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = InetRequestBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
