// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, ErrorContext, NlasIterator, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    types::{ShutdownFlags, SocketCookie, SocketKind, SocketState},
    unix::attributes::{
        MemInfo, UnixDiagAttribute, UnixDiagAttributeValue, UnixDiagName,
        UnixDiagReceiveQueueLength, Vfs,
    },
};

use netlink_packet_core::{append_bytes, EncodeError};

const AF_UNIX: u8 = libc::AF_UNIX as u8;
const UNIX_RESPONSE_HEADER_LEN: usize = size_of::<UnixResponseBuffer>();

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
pub(crate) struct UnixResponseBuffer {
    family: u8,
    kind: u8,
    state: u8,
    pad: u8,
    inode: u32,
    cookie: [u8; 8],
}

/// The fixed header of a Unix-domain socket diagnostic response.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct UnixResponseHeader {
    /// Socket type. Unix-domain sockets are normally `SOCK_STREAM`,
    /// `SOCK_DGRAM`, or `SOCK_SEQPACKET`.
    pub kind: SocketKind,
    /// Kernel socket state. Unix sockets reuse the Linux TCP state
    /// numbering; common values are `TCP_ESTABLISHED` and `TCP_LISTEN`, and
    /// unconnected sockets may report zero.
    pub state: SocketState,
    /// Socket inode number.
    pub inode: u32,
    /// Opaque kernel socket cookie.
    pub cookie: SocketCookie,
}

impl UnixResponseHeader {
    /// Construct a header with the supplied socket metadata.
    pub const fn new(
        kind: SocketKind,
        state: SocketState,
        inode: u32,
        cookie: SocketCookie,
    ) -> Self {
        Self {
            kind,
            state,
            inode,
            cookie,
        }
    }

    /// Set the socket kind.
    pub const fn with_kind(mut self, kind: SocketKind) -> Self {
        self.kind = kind;
        self
    }

    /// Set the socket state.
    pub const fn with_state(mut self, state: SocketState) -> Self {
        self.state = state;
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

impl Default for UnixResponseHeader {
    fn default() -> Self {
        Self::new(
            SocketKind::default(),
            SocketState::default(),
            0,
            SocketCookie::ZERO,
        )
    }
}

impl Parseable<[u8]> for UnixResponseHeader {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UnixResponseBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    UNIX_RESPONSE_HEADER_LEN,
                )
            })?;
        if raw.family != AF_UNIX {
            return Err(format!(
                "unsupported address family {}: expected AF_UNIX ({AF_UNIX})",
                raw.family
            )
            .into());
        }
        if raw.pad != 0 {
            return Err(format!(
                "invalid Unix diagnostic response padding {}, expected 0",
                raw.pad
            )
            .into());
        }

        Ok(Self {
            kind: SocketKind::from(raw.kind),
            state: SocketState::from(raw.state),
            inode: raw.inode,
            cookie: SocketCookie::new(raw.cookie),
        })
    }
}

impl From<&UnixResponseHeader> for UnixResponseBuffer {
    fn from(header: &UnixResponseHeader) -> Self {
        Self {
            family: AF_UNIX,
            kind: header.kind.into(),
            state: header.state.into(),
            pad: 0,
            inode: header.inode,
            cookie: header.cookie.into_bytes(),
        }
    }
}

impl Emitable for UnixResponseHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UnixResponseBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// A decoded Unix-domain sock-diag response.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct UnixResponse {
    /// Fixed response header.
    pub header: UnixResponseHeader,
    /// Attributes decoded according to the Unix response type space.
    pub attributes: Vec<UnixDiagAttribute>,
}

impl UnixResponse {
    /// Construct a Unix response with no attributes.
    pub fn new(header: UnixResponseHeader) -> Self {
        Self {
            header,
            attributes: Vec::new(),
        }
    }

    /// Replace the response attributes.
    pub fn with_attributes(
        mut self,
        attributes: Vec<UnixDiagAttribute>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// Append one response attribute.
    pub fn push_attribute(mut self, attribute: UnixDiagAttribute) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Return the peer inode reported by `UNIX_DIAG_PEER`.
    pub fn peer(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::Peer(inode) = &attribute.value {
                Some(*inode)
            } else {
                None
            }
        })
    }

    /// Return the bound name reported by `UNIX_DIAG_NAME`.
    pub fn name(&self) -> Option<&UnixDiagName> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::Name(name) = &attribute.value {
                Some(name)
            } else {
                None
            }
        })
    }

    /// Return the pending connection inode list reported by
    /// `UNIX_DIAG_ICONS`.
    pub fn pending_connections(&self) -> Option<&[u32]> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::PendingConnections(connections) =
                &attribute.value
            {
                Some(&connections[..])
            } else {
                None
            }
        })
    }

    /// Return the `UNIX_DIAG_VFS` inode and device pair.
    pub fn vfs(&self) -> Option<&Vfs> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::Vfs(vfs) = &attribute.value {
                Some(vfs)
            } else {
                None
            }
        })
    }

    /// Return the decoded `UNIX_DIAG_MEMINFO` counters.
    pub fn mem_info(&self) -> Option<MemInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::MemInfo(mem_info) = &attribute.value
            {
                Some(*mem_info)
            } else {
                None
            }
        })
    }

    /// Return the `sk_shutdown` bitmask.
    pub fn shutdown_flags(&self) -> Option<ShutdownFlags> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::Shutdown(flags) = &attribute.value {
                Some(*flags)
            } else {
                None
            }
        })
    }

    /// Return the socket owner UID reported by `UNIX_DIAG_UID`.
    pub fn uid(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::Uid(uid) = &attribute.value {
                Some(*uid)
            } else {
                None
            }
        })
    }

    fn receive_queue_length(&self) -> Option<UnixDiagReceiveQueueLength> {
        self.attributes.iter().find_map(|attribute| {
            if let UnixDiagAttributeValue::ReceiveQueueLength(value) =
                &attribute.value
            {
                Some(*value)
            } else {
                None
            }
        })
    }

    /// For a listening socket, return the first `UNIX_DIAG_RQLEN` word:
    /// the number of pending connections.
    pub fn number_of_pending_connections(&self) -> Option<u32> {
        if self.header.state == SocketState::Listen {
            self.receive_queue_length().map(|rqlen| rqlen.receive_queue)
        } else {
            None
        }
    }

    /// For a listening socket, return the second `UNIX_DIAG_RQLEN` word:
    /// the `listen(2)` backlog limit.
    pub fn max_number_of_pending_connections(&self) -> Option<u32> {
        if self.header.state == SocketState::Listen {
            self.receive_queue_length().map(|rqlen| rqlen.send_queue)
        } else {
            None
        }
    }

    /// For a non-listening socket, return the first `UNIX_DIAG_RQLEN` word:
    /// queued bytes reported by the kernel's Unix receive queue.
    pub fn receive_queue_size(&self) -> Option<u32> {
        if self.header.state == SocketState::Listen {
            None
        } else {
            self.receive_queue_length().map(|rqlen| rqlen.receive_queue)
        }
    }

    /// For a non-listening socket, return the second `UNIX_DIAG_RQLEN` word:
    /// memory accounted to outgoing data from this socket.
    pub fn send_queue_size(&self) -> Option<u32> {
        if self.header.state == SocketState::Listen {
            None
        } else {
            self.receive_queue_length().map(|rqlen| rqlen.send_queue)
        }
    }

    /// Return `sk_sndbuf - 32`, matching the kernel's datagram payload check
    /// in `unix_dgram_sendmsg`.
    pub fn max_datagram_size(&self) -> Option<u32> {
        const UNIX_DATAGRAM_OVERHEAD: u32 = 32;
        self.mem_info().map(|mem_info| {
            mem_info.sk_sndbuf.saturating_sub(UNIX_DATAGRAM_OVERHEAD)
        })
    }

    /// Return the `sk_wmem_queued` memory counter for outgoing data.
    pub fn memory_used_for_outgoing_data(&self) -> Option<u32> {
        self.mem_info().map(|mem_info| mem_info.sk_wmem_queued)
    }
}

impl Default for UnixResponse {
    fn default() -> Self {
        Self::new(UnixResponseHeader::default())
    }
}

impl Parseable<[u8]> for UnixResponse {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        if payload.len() < UNIX_RESPONSE_HEADER_LEN {
            return Err(DecodeError::buffer_too_small(
                payload.len(),
                UNIX_RESPONSE_HEADER_LEN,
            ));
        }

        let header =
            UnixResponseHeader::parse(&payload[..UNIX_RESPONSE_HEADER_LEN])
                .context("failed to parse unix response header")?;
        let mut attributes = Vec::new();
        for nla_buf in NlasIterator::new(&payload[UNIX_RESPONSE_HEADER_LEN..])?
        {
            attributes.push(
                UnixDiagAttribute::parse(&nla_buf)
                    .context("failed to parse unix response attributes")?,
            );
        }
        Ok(UnixResponse { header, attributes })
    }
}

impl Emitable for UnixResponse {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}
