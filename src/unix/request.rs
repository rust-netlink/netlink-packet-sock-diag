// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{DecodeError, EmitWriter, Emitable, Parseable};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::types::SocketCookie;

const AF_UNIX: u8 = libc::AF_UNIX as u8;

const TCP_ESTABLISHED: u8 = 1;
const TCP_LISTEN: u8 = 10;

const UDIAG_SHOW_NAME: u32 = 1;
const UDIAG_SHOW_VFS: u32 = 1 << 1;
const UDIAG_SHOW_PEER: u32 = 1 << 2;
const UDIAG_SHOW_ICONS: u32 = 1 << 3;
const UDIAG_SHOW_RQLEN: u32 = 1 << 4;
const UDIAG_SHOW_MEMINFO: u32 = 1 << 5;
const UDIAG_SHOW_UID: u32 = 1 << 6;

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
pub(crate) struct UnixRequestBuffer {
    // The address family; it should be set to `AF_UNIX`
    family: u8,
    // This field should be set to `0`
    protocol: u8,
    // This field should be set to `0`
    pad: u16,
    // This is a bit mask that defines a filter of sockets
    // states. Only those sockets whose states are in this mask will
    // be reported. Ignored when querying for an individual
    // socket. Supported values are:
    //
    // ```no_rust
    // 1 << UNIX_ESTABLISHED
    // 1 << UNIX_LISTEN
    // ```
    state_flags: u32,
    // This is an inode number when querying for an individual
    // socket. Ignored when querying for a list of sockets.
    inode: u32,
    // This is a set of flags defining what kind of information to
    // report. Supported values are the `UDIAG_SHOW_*` constants.
    show_flags: u32,
    // This is an array of opaque identifiers that could be used
    // along with udiag_ino to specify an individual socket. It is
    // ignored when querying for a list of sockets, as well as when
    // all its elements are set to `0xff`.
    cookie: [u8; 8],
}

/// The request for UNIX domain sockets
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct UnixRequest {
    /// This is a bit mask that defines a filter of sockets states.
    ///
    /// Only those sockets whose states are in this mask will be reported.
    /// Ignored when querying for an individual socket.
    pub state_flags: StateFlags,
    /// This is an inode number when querying for an individual socket.
    ///
    /// Ignored when querying for a list of sockets.
    pub inode: u32,
    /// This is a set of flags defining what kind of information to report.
    ///
    /// Each requested kind of information is reported back as a netlink
    /// attribute
    pub show_flags: ShowFlags,
    /// This is an opaque identifiers that could be used to specify an
    /// individual socket.
    pub cookie: SocketCookie,
    /// Bytes following the fixed `unix_diag_req` header.
    ///
    /// The kernel accepts and ignores trailing request payload data today.
    /// Retain it verbatim for lossless decoding and re-emission.
    pub remains: Vec<u8>,
}

impl UnixRequest {
    /// Construct a Unix-domain dump request with empty filters.
    pub const fn new() -> Self {
        Self {
            state_flags: StateFlags::empty(),
            inode: 0,
            show_flags: ShowFlags::empty(),
            cookie: SocketCookie::ZERO,
            remains: Vec::new(),
        }
    }

    /// Set the socket-state filter mask.
    pub const fn with_state_flags(mut self, state_flags: StateFlags) -> Self {
        self.state_flags = state_flags;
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

impl Default for UnixRequest {
    fn default() -> Self {
        Self::new()
    }
}

bitflags! {
    /// Bitmask that defines a filter of UNIX socket states
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    pub struct StateFlags: u32 {
        /// Include established sockets.
        const ESTABLISHED = 1 << TCP_ESTABLISHED;
        /// Include listening sockets.
        const LISTEN = 1 << TCP_LISTEN;
    }
}

bitflags! {
    /// Bitmask that defines what kind of information to
    /// report. Supported values are the `UDIAG_SHOW_*` constants.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    pub struct ShowFlags: u32 {
        /// Request `UNIX_DIAG_NAME`.
        const NAME = UDIAG_SHOW_NAME;
        /// Request `UNIX_DIAG_VFS`.
        const VFS = UDIAG_SHOW_VFS;
        /// Request `UNIX_DIAG_PEER`.
        const PEER = UDIAG_SHOW_PEER;
        /// Request `UNIX_DIAG_ICONS`.
        const ICONS = UDIAG_SHOW_ICONS;
        /// Request `UNIX_DIAG_RQLEN`.
        const RQLEN = UDIAG_SHOW_RQLEN;
        /// Request `UNIX_DIAG_MEMINFO`.
        const MEMINFO = UDIAG_SHOW_MEMINFO;
        /// Request `UNIX_DIAG_UID`.
        const UID = UDIAG_SHOW_UID;
    }
}

impl Parseable<[u8]> for UnixRequest {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) = UnixRequestBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UnixRequestBuffer>(),
                )
            })?;
        if raw.family != AF_UNIX {
            return Err(format!(
                "unsupported address family {}: expected AF_UNIX ({AF_UNIX})",
                raw.family
            )
            .into());
        }
        if raw.protocol != 0 {
            return Err(format!(
                "unsupported Unix diagnostic protocol {}: expected 0",
                raw.protocol
            )
            .into());
        }
        let pad = raw.pad;
        if pad != 0 {
            return Err(format!(
                "invalid Unix diagnostic request padding {}, expected 0",
                pad
            )
            .into());
        }

        Ok(Self {
            state_flags: StateFlags::from_bits_retain(raw.state_flags),
            inode: raw.inode,
            show_flags: ShowFlags::from_bits_retain(raw.show_flags),
            cookie: SocketCookie::new(raw.cookie),
            remains: remains.to_vec(),
        })
    }
}

impl From<&UnixRequest> for UnixRequestBuffer {
    fn from(value: &UnixRequest) -> Self {
        Self {
            family: AF_UNIX,
            protocol: 0,
            pad: 0,
            state_flags: value.state_flags.bits(),
            inode: value.inode,
            show_flags: value.show_flags.bits(),
            cookie: value.cookie.into_bytes(),
        }
    }
}

impl Emitable for UnixRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UnixRequestBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}
