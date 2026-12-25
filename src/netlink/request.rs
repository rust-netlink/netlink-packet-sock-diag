// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{netlink::protocol::NetlinkProtocol, types::SocketCookie};

const AF_NETLINK: u8 = libc::AF_NETLINK as u8;

const NDIAG_SHOW_MEMINFO: u32 = 1;
const NDIAG_SHOW_GROUPS: u32 = 1 << 1;
const NDIAG_SHOW_RING_CFG: u32 = 1 << 2;
const NDIAG_SHOW_FLAGS: u32 = 1 << 3;

const NETLINK_REQUEST_HEADER_LEN: usize = size_of::<NetlinkRequestBuffer>();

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
pub(crate) struct NetlinkRequestBuffer {
    family: u8,
    protocol: u8,
    pad: u16,
    inode: u32,
    show_flags: u32,
    cookie: [u8; 8],
}

/// A request for `AF_NETLINK` sockets.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NetlinkRequest {
    /// The netlink protocol to query, or [`NetlinkProtocol::All`] to query
    /// every protocol.
    pub protocol: NetlinkProtocol,
    /// Socket inode number for an exact query, or zero for a dump.
    pub inode: u32,
    /// Set of flags selecting which attributes the kernel reports.
    pub show_flags: ShowFlags,
    /// Opaque socket cookie. Use [`SocketCookie::ZERO`] for dumps.
    pub cookie: SocketCookie,
    /// Bytes following the fixed `netlink_diag_req` header.
    ///
    /// The kernel requires at least the fixed header and ignores trailing
    /// bytes. Retain them verbatim for lossless decoding and re-emission.
    pub remains: Vec<u8>,
}

impl NetlinkRequest {
    /// Construct a dump request for every netlink protocol.
    pub const fn new() -> Self {
        Self {
            protocol: NetlinkProtocol::All,
            inode: 0,
            show_flags: ShowFlags::empty(),
            cookie: SocketCookie::ZERO,
            remains: Vec::new(),
        }
    }

    /// Set the netlink protocol filter.
    pub const fn with_protocol(mut self, protocol: NetlinkProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the socket inode filter.
    pub const fn with_inode(mut self, inode: u32) -> Self {
        self.inode = inode;
        self
    }

    /// Set the attributes requested from the kernel.
    pub const fn with_show_flags(mut self, show_flags: ShowFlags) -> Self {
        self.show_flags = show_flags;
        self
    }

    /// Set the opaque socket cookie.
    pub const fn with_cookie(mut self, cookie: SocketCookie) -> Self {
        self.cookie = cookie;
        self
    }

    /// Replace the raw bytes following the fixed request header.
    pub fn with_remains(mut self, remains: Vec<u8>) -> Self {
        self.remains = remains;
        self
    }
}

impl Default for NetlinkRequest {
    fn default() -> Self {
        Self::new()
    }
}

bitflags! {
    /// Bitmask selecting the netlink socket attributes to report.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct ShowFlags: u32 {
        /// Request `NETLINK_DIAG_MEMINFO`.
        const MEMINFO = NDIAG_SHOW_MEMINFO;
        /// Request `NETLINK_DIAG_GROUPS`.
        const GROUPS = NDIAG_SHOW_GROUPS;
        /// Request `NETLINK_DIAG_RX_RING` and `NETLINK_DIAG_TX_RING`.
        ///
        /// Ring configuration reporting is deprecated since Linux 4.6 and
        /// current kernels do not emit the ring attributes.
        const RING_CFG = NDIAG_SHOW_RING_CFG;
        /// Request `NETLINK_DIAG_FLAGS`.
        const FLAGS = NDIAG_SHOW_FLAGS;
    }
}

impl Parseable<[u8]> for NetlinkRequest {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) = NetlinkRequestBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    NETLINK_REQUEST_HEADER_LEN,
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
        let pad = raw.pad;
        if pad != 0 {
            return Err(format!(
                "invalid netlink diagnostic request padding {pad}, expected 0"
            )
            .into());
        }

        Ok(Self {
            protocol: NetlinkProtocol::from(raw.protocol),
            inode: raw.inode,
            show_flags: ShowFlags::from_bits_retain(raw.show_flags),
            cookie: SocketCookie::new(raw.cookie),
            remains: remains.to_vec(),
        })
    }
}

impl From<&NetlinkRequest> for NetlinkRequestBuffer {
    fn from(value: &NetlinkRequest) -> Self {
        Self {
            family: AF_NETLINK,
            protocol: value.protocol.as_u8(),
            pad: 0,
            inode: value.inode,
            show_flags: value.show_flags.bits(),
            cookie: value.cookie.into_bytes(),
        }
    }
}

impl Emitable for NetlinkRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = NetlinkRequestBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}
