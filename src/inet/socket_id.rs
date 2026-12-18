// SPDX-License-Identifier: MIT

use std::{
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{constants::*, types::AddressFamily};

/// The eight-byte opaque socket cookie carried by [`SocketId`].
///
/// A zero cookie is used for dump requests. Exact socket queries use the
/// cookie returned by an earlier response, or [`NO_COOKIE`] when the kernel
/// should match the socket without validating its cookie.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct SocketCookie([u8; 8]);

impl SocketCookie {
    /// Cookie value used by dump requests.
    pub const ZERO: Self = Self([0; 8]);

    /// Sentinel requesting that cookie validation be skipped.
    pub const NO_COOKIE: Self = Self([0xff; 8]);

    /// Construct a cookie from its exact eight-byte wire representation.
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// Return the exact eight-byte wire representation.
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Consume the cookie and return its exact wire bytes.
    pub const fn into_bytes(self) -> [u8; 8] {
        self.0
    }

    /// Return whether this is the kernel's no-cookie sentinel.
    pub fn is_no_cookie(&self) -> bool {
        self.0 == NO_COOKIE
    }
}

impl From<[u8; 8]> for SocketCookie {
    fn from(bytes: [u8; 8]) -> Self {
        Self::new(bytes)
    }
}

impl From<SocketCookie> for [u8; 8] {
    fn from(cookie: SocketCookie) -> Self {
        cookie.into_bytes()
    }
}

/// The no-cookie sentinel stored in `inet_diag_sockid.idiag_cookie`.
pub const NO_COOKIE: [u8; 8] = [0xff; 8];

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
pub(crate) struct SocketIdBuffer {
    source_port: u16,
    destination_port: u16,
    source_address: [u8; 16],
    destination_address: [u8; 16],
    interface_id: u32,
    cookie: [u8; 8],
}

/// An IPv4 inet-diag socket identifier.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct SocketIdV4 {
    /// Source port in host byte order.
    pub source_port: u16,
    /// Destination port in host byte order.
    pub destination_port: u16,
    /// Source IPv4 address.
    pub source_address: Ipv4Addr,
    /// Destination IPv4 address.
    pub destination_address: Ipv4Addr,
    /// Bound interface index.
    pub interface_id: u32,
    /// Opaque socket cookie.
    pub cookie: SocketCookie,
}

impl SocketIdV4 {
    /// Construct a zero-valued IPv4 dump-filter socket identifier.
    pub const fn dump() -> Self {
        Self {
            source_port: 0,
            destination_port: 0,
            source_address: Ipv4Addr::UNSPECIFIED,
            destination_address: Ipv4Addr::UNSPECIFIED,
            interface_id: 0,
            cookie: SocketCookie::ZERO,
        }
    }

    /// Construct a zero-valued IPv4 query using the no-cookie sentinel.
    pub const fn no_cookie() -> Self {
        Self {
            source_port: 0,
            destination_port: 0,
            source_address: Ipv4Addr::UNSPECIFIED,
            destination_address: Ipv4Addr::UNSPECIFIED,
            interface_id: 0,
            cookie: SocketCookie::NO_COOKIE,
        }
    }

    /// Construct an exact IPv4 socket query with its captured cookie.
    pub const fn exact(
        source_port: u16,
        destination_port: u16,
        source_address: Ipv4Addr,
        destination_address: Ipv4Addr,
        interface_id: u32,
        cookie: SocketCookie,
    ) -> Self {
        Self {
            source_port,
            destination_port,
            source_address,
            destination_address,
            interface_id,
            cookie,
        }
    }

    /// Set the bound interface index.
    pub const fn with_interface_id(mut self, interface_id: u32) -> Self {
        self.interface_id = interface_id;
        self
    }

    /// Set the opaque socket cookie.
    pub const fn with_cookie(mut self, cookie: SocketCookie) -> Self {
        self.cookie = cookie;
        self
    }
}

/// An IPv6 inet-diag socket identifier.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct SocketIdV6 {
    /// Source port in host byte order.
    pub source_port: u16,
    /// Destination port in host byte order.
    pub destination_port: u16,
    /// Source IPv6 address.
    pub source_address: Ipv6Addr,
    /// Destination IPv6 address.
    pub destination_address: Ipv6Addr,
    /// Bound interface index.
    pub interface_id: u32,
    /// Opaque socket cookie.
    pub cookie: SocketCookie,
}

impl SocketIdV6 {
    /// Construct a zero-valued IPv6 dump-filter socket identifier.
    pub const fn dump() -> Self {
        Self {
            source_port: 0,
            destination_port: 0,
            source_address: Ipv6Addr::UNSPECIFIED,
            destination_address: Ipv6Addr::UNSPECIFIED,
            interface_id: 0,
            cookie: SocketCookie::ZERO,
        }
    }

    /// Construct a zero-valued IPv6 query using the no-cookie sentinel.
    pub const fn no_cookie() -> Self {
        Self {
            source_port: 0,
            destination_port: 0,
            source_address: Ipv6Addr::UNSPECIFIED,
            destination_address: Ipv6Addr::UNSPECIFIED,
            interface_id: 0,
            cookie: SocketCookie::NO_COOKIE,
        }
    }

    /// Construct an exact IPv6 socket query with its captured cookie.
    pub const fn exact(
        source_port: u16,
        destination_port: u16,
        source_address: Ipv6Addr,
        destination_address: Ipv6Addr,
        interface_id: u32,
        cookie: SocketCookie,
    ) -> Self {
        Self {
            source_port,
            destination_port,
            source_address,
            destination_address,
            interface_id,
            cookie,
        }
    }

    /// Set the bound interface index.
    pub const fn with_interface_id(mut self, interface_id: u32) -> Self {
        self.interface_id = interface_id;
        self
    }

    /// Set the opaque socket cookie.
    pub const fn with_cookie(mut self, cookie: SocketCookie) -> Self {
        self.cookie = cookie;
        self
    }
}

/// A socket identifier whose variant always matches its wire address family.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum SocketId {
    /// An IPv4 socket identifier.
    V4(SocketIdV4),
    /// An IPv6 socket identifier.
    V6(SocketIdV6),
}

impl SocketId {
    /// Construct a zero-valued IPv4 dump-filter socket identifier.
    pub const fn v4_dump() -> Self {
        Self::V4(SocketIdV4::dump())
    }

    /// Construct a zero-valued IPv6 dump-filter socket identifier.
    pub const fn v6_dump() -> Self {
        Self::V6(SocketIdV6::dump())
    }

    /// Construct an IPv4 exact-query identifier with the captured cookie.
    pub const fn v4_exact(socket: SocketIdV4) -> Self {
        Self::V4(socket)
    }

    /// Construct an IPv6 exact-query identifier with the captured cookie.
    pub const fn v6_exact(socket: SocketIdV6) -> Self {
        Self::V6(socket)
    }

    /// Return the address family encoded by this socket identifier.
    pub const fn family(&self) -> AddressFamily {
        match self {
            Self::V4(_) => AddressFamily::Inet,
            Self::V6(_) => AddressFamily::Inet6,
        }
    }

    /// Return source and destination addresses as a typed pair.
    pub fn addresses(&self) -> (IpAddr, IpAddr) {
        match self {
            Self::V4(socket) => (
                IpAddr::V4(socket.source_address),
                IpAddr::V4(socket.destination_address),
            ),
            Self::V6(socket) => (
                IpAddr::V6(socket.source_address),
                IpAddr::V6(socket.destination_address),
            ),
        }
    }

    /// Return the opaque socket cookie.
    pub const fn cookie(&self) -> SocketCookie {
        match self {
            Self::V4(socket) => socket.cookie,
            Self::V6(socket) => socket.cookie,
        }
    }

    /// Return the source port.
    pub const fn source_port(&self) -> u16 {
        match self {
            Self::V4(socket) => socket.source_port,
            Self::V6(socket) => socket.source_port,
        }
    }

    /// Return the destination port.
    pub const fn destination_port(&self) -> u16 {
        match self {
            Self::V4(socket) => socket.destination_port,
            Self::V6(socket) => socket.destination_port,
        }
    }
}

impl ParseableParametrized<[u8], u8> for SocketId {
    fn parse_with_param(payload: &[u8], af: u8) -> Result<Self, DecodeError> {
        let (raw, _) =
            SocketIdBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SocketIdBuffer>(),
                )
            })?;

        let socket_id = match af {
            AF_INET => Self::V4(SocketIdV4 {
                source_port: u16::from_be(raw.source_port),
                destination_port: u16::from_be(raw.destination_port),
                source_address: Ipv4Addr::new(
                    raw.source_address[0],
                    raw.source_address[1],
                    raw.source_address[2],
                    raw.source_address[3],
                ),
                destination_address: Ipv4Addr::new(
                    raw.destination_address[0],
                    raw.destination_address[1],
                    raw.destination_address[2],
                    raw.destination_address[3],
                ),
                interface_id: raw.interface_id,
                cookie: SocketCookie::new(raw.cookie),
            }),
            AF_INET6 => Self::V6(SocketIdV6 {
                source_port: u16::from_be(raw.source_port),
                destination_port: u16::from_be(raw.destination_port),
                source_address: Ipv6Addr::from(raw.source_address),
                destination_address: Ipv6Addr::from(raw.destination_address),
                interface_id: raw.interface_id,
                cookie: SocketCookie::new(raw.cookie),
            }),
            _ => {
                return Err(DecodeError::from(format!(
                    "unsupported address family {af}: expected AF_INET \
                     ({AF_INET}) or AF_INET6 ({AF_INET6})"
                )));
            }
        };
        Ok(socket_id)
    }
}

impl From<&SocketId> for SocketIdBuffer {
    fn from(value: &SocketId) -> Self {
        match value {
            SocketId::V4(socket) => {
                let mut source_address = [0u8; 16];
                source_address[..4]
                    .copy_from_slice(&socket.source_address.octets());
                let mut destination_address = [0u8; 16];
                destination_address[..4]
                    .copy_from_slice(&socket.destination_address.octets());
                Self {
                    source_port: socket.source_port.to_be(),
                    destination_port: socket.destination_port.to_be(),
                    source_address,
                    destination_address,
                    interface_id: socket.interface_id,
                    cookie: socket.cookie.into_bytes(),
                }
            }
            SocketId::V6(socket) => Self {
                source_port: socket.source_port.to_be(),
                destination_port: socket.destination_port.to_be(),
                source_address: socket.source_address.octets(),
                destination_address: socket.destination_address.octets(),
                interface_id: socket.interface_id,
                cookie: socket.cookie.into_bytes(),
            },
        }
    }
}

impl Emitable for SocketId {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SocketIdBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
