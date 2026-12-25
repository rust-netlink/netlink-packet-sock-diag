// SPDX-License-Identifier: MIT

use std::{
    ffi::{CStr, OsString},
    mem::size_of,
    os::unix::ffi::{OsStrExt, OsStringExt},
};

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, parse_u8, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeError, EncodeErrorKind, ErrorContext, Nla,
    NlaBuffer, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::types::{NlaFlags, ShutdownFlags};

const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_VFS: u16 = 1;
const UNIX_DIAG_PEER: u16 = 2;
const UNIX_DIAG_ICONS: u16 = 3;
const UNIX_DIAG_RQLEN: u16 = 4;
const UNIX_DIAG_MEMINFO: u16 = 5;
const UNIX_DIAG_SHUTDOWN: u16 = 6;
const UNIX_DIAG_UID: u16 = 7;

const UNIX_PATH_MAX: usize = 108;

/// Bound name of a Unix-domain socket.
#[derive(Debug, Eq, PartialEq, Clone)]
#[non_exhaustive]
pub enum UnixDiagName {
    /// Filesystem pathname to which the socket was bound.
    Pathname(OsString),
    /// Abstract socket address to which the socket was bound.
    Abstract(Vec<u8>),
}

impl UnixDiagName {
    /// Construct a filesystem pathname attribute.
    pub fn pathname(path: impl Into<OsString>) -> Self {
        Self::Pathname(path.into())
    }

    /// Construct an abstract socket address attribute.
    pub fn abstract_name(address: impl Into<Vec<u8>>) -> Self {
        Self::Abstract(address.into())
    }
}

impl Default for UnixDiagName {
    fn default() -> Self {
        Self::Abstract(Vec::new())
    }
}

impl<T: AsRef<[u8]>> Parseable<T> for UnixDiagName {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        if buf.len() > UNIX_PATH_MAX {
            return Err(DecodeError::from(format!(
                "Unix address is too long: {} bytes, maximum is \
                 {UNIX_PATH_MAX}",
                buf.len()
            )));
        }
        if let Some((0, address)) = buf.split_first() {
            Ok(UnixDiagName::Abstract(address.to_owned()))
        } else {
            let pathname = CStr::from_bytes_with_nul(buf).map_err(|err| {
                DecodeError::from(format!("invalid Unix pathname: {err}"))
            })?;
            Ok(UnixDiagName::Pathname(OsString::from_vec(
                pathname.to_bytes().to_vec(),
            )))
        }
    }
}

impl Emitable for UnixDiagName {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            UnixDiagName::Pathname(pathname) => {
                let bytes = pathname.as_bytes();
                if bytes.is_empty() {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        "Unix pathname cannot be empty",
                    ));
                }
                if bytes.contains(&0) {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        "Unix pathname contains an embedded NUL byte",
                    ));
                }
                if bytes.len() + 1 > UNIX_PATH_MAX {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "Unix pathname is too long: {} bytes with NUL, \
                             maximum is {UNIX_PATH_MAX}",
                            bytes.len() + 1
                        ),
                    ));
                }
                append_bytes(out, bytes);
                out.push(0);
            }
            UnixDiagName::Abstract(address) => {
                if address.len() + 1 > UNIX_PATH_MAX {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "Unix abstract address is too long: {} bytes \
                             including leading NUL, maximum is \
                             {UNIX_PATH_MAX}",
                            address.len() + 1
                        ),
                    ));
                }
                out.push(0);
                append_bytes(out, address);
            }
        }
        Ok(())
    }
}

/// Receive and send queue lengths of a Unix socket. This structure is known as
/// `struct unix_diag_rqlen` in the kernel.
///
/// The meaning of both values depends on the socket state. For a listening
/// socket, [`Self::receive_queue`] is the pending-connection count and
/// [`Self::send_queue`] is the `listen(2)` backlog limit. For other sockets,
/// they report the receive queue length and outgoing data memory accounting
/// respectively.
#[derive(Debug, Eq, PartialEq, Clone, Copy, Default)]
#[non_exhaustive]
pub struct UnixDiagReceiveQueueLength {
    /// `udiag_rqueue`
    pub receive_queue: u32,
    /// `udiag_wqueue`
    pub send_queue: u32,
}

impl UnixDiagReceiveQueueLength {
    /// Construct from the receive and send queue values.
    pub const fn new(receive_queue: u32, send_queue: u32) -> Self {
        Self {
            receive_queue,
            send_queue,
        }
    }

    /// Parse an eight-byte `UNIX_DIAG_RQLEN` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        if payload.len() != 8 {
            return Err(DecodeError::from("invalid UNIX_DIAG_RQLEN"));
        }
        Ok(Self {
            receive_queue: parse_u32(&payload[..4])?,
            send_queue: parse_u32(&payload[4..])?,
        })
    }
}

impl Emitable for UnixDiagReceiveQueueLength {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.receive_queue);
        append_u32(out, self.send_queue);
        Ok(())
    }
}

/// A Unix-domain sock-diag attribute, including its NLA type-word flags.
#[derive(Debug, Eq, PartialEq, Clone)]
#[non_exhaustive]
pub struct UnixDiagAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// The decoded attribute payload.
    pub value: UnixDiagAttributeValue,
}

impl UnixDiagAttribute {
    /// Construct an attribute with no NLA flags.
    pub const fn new(value: UnixDiagAttributeValue) -> Self {
        Self {
            flags: NlaFlags::empty(),
            value,
        }
    }

    /// Set flags on the netlink attribute type word.
    pub const fn with_flags(mut self, flags: NlaFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl From<UnixDiagAttributeValue> for UnixDiagAttribute {
    fn from(value: UnixDiagAttributeValue) -> Self {
        Self::new(value)
    }
}

impl Default for UnixDiagAttribute {
    fn default() -> Self {
        Self::new(UnixDiagAttributeValue::default())
    }
}

/// The decoded value of a Unix-domain sock-diag attribute.
#[derive(Debug, Eq, PartialEq, Clone)]
#[non_exhaustive]
pub enum UnixDiagAttributeValue {
    /// Name to which the socket was bound. This attribute is known as
    /// `UNIX_DIAG_NAME` in the kernel.
    Name(UnixDiagName),
    /// VFS information for this socket. This attribute is known as
    /// `UNIX_DIAG_VFS` in the kernel.
    Vfs(Vfs),
    /// Inode number of the socket's peer. This attribute is reported
    /// for connected socket only. This attribute is known as
    /// `UNIX_DIAG_PEER` in the kernel.
    Peer(u32),
    /// The payload associated with this attribute is an array of
    /// inode numbers of sockets that have passed the `connect(2)`
    /// call, but haven't been processed with `accept(2)` yet. This
    /// attribute is reported for listening sockets only. This
    /// attribute is known as `UNIX_DIAG_ICONS` in the kernel.
    PendingConnections(Vec<u32>),
    /// Receive and outgoing queue information reported by
    /// `UNIX_DIAG_RQLEN`. See [`UnixDiagReceiveQueueLength`] for the
    /// state-dependent interpretation.
    ReceiveQueueLength(UnixDiagReceiveQueueLength),
    /// Socket memory information. See [`MemInfo`] for more details.
    MemInfo(MemInfo),
    /// Shutdown state reported by `sk_shutdown`.
    Shutdown(ShutdownFlags),
    /// Socket owner UID.
    Uid(u32),
    /// Unknown attribute
    Other(DefaultNla),
}

impl Default for UnixDiagAttributeValue {
    fn default() -> Self {
        Self::Other(DefaultNla::new(UNIX_DIAG_NAME, Vec::new()))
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
pub(crate) struct VfsBuffer {
    inode: u32,
    device: u32,
}

/// Filesystem identity reported by `UNIX_DIAG_VFS`.
#[derive(Debug, Eq, PartialEq, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Vfs {
    /// Inode number
    pub inode: u32,
    /// Device number
    pub device: u32,
}

impl Vfs {
    /// Construct a VFS identifier from its inode and device numbers.
    pub const fn new(inode: u32, device: u32) -> Self {
        Self { inode, device }
    }

    /// Parse the `struct unix_diag_vfs` inode and device fields.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = VfsBuffer::ref_from_prefix(payload).map_err(|_| {
            DecodeError::buffer_too_small(payload.len(), size_of::<VfsBuffer>())
        })?;
        Ok(Self {
            inode: raw.inode,
            device: raw.device,
        })
    }
}

impl From<&Vfs> for VfsBuffer {
    fn from(value: &Vfs) -> Self {
        Self {
            inode: value.inode,
            device: value.device,
        }
    }
}

impl Emitable for Vfs {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = VfsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// Socket memory counters reported by `UNIX_DIAG_MEMINFO`.
///
/// This uses the same nine-word `SK_MEMINFO_*` layout as
/// `INET_DIAG_SKMEMINFO`. The backlog and drops words were added in later
/// kernels and are retained as optional fields.
#[derive(Debug, PartialEq, Eq, Copy, Clone, Default)]
#[non_exhaustive]
pub struct MemInfo {
    /// Value of `sk_rmem_alloc`; often zero for Unix sockets because queued
    /// datagrams are accounted to the sending socket.
    pub sk_rmem_alloc: u32,
    /// Value of `sk_rcvbuf` (`SO_RCVBUF`, which has no effect on Unix
    /// sockets).
    pub sk_rcvbuf: u32,
    /// Value of `sk_wmem_alloc`, including `sk_buff` overhead for data
    /// queued on peer sockets.
    pub sk_wmem_alloc: u32,
    /// Raw `sk_sndbuf` value (`SO_SNDBUF`). The usable datagram payload is
    /// 32 bytes smaller; see [`UnixResponse::max_datagram_size`].
    ///
    /// [`UnixResponse::max_datagram_size`]: crate::unix::UnixResponse::max_datagram_size
    pub sk_sndbuf: u32,
    /// Value of `sk_forward_alloc`.
    pub sk_forward_alloc: u32,
    /// Value of `sk_wmem_queued`.
    pub sk_wmem_queued: u32,
    /// Value of `sk_omem_alloc`, used for socket options and similar
    /// allocations.
    pub sk_optmem: u32,
    /// Optional eighth word reporting the socket backlog length.
    pub backlog_queue_length: Option<u32>,
    /// Optional ninth word reporting dropped packets.
    pub drops: Option<u32>,
}

impl MemInfo {
    const WORDS_WITHOUT_BACKLOG: usize = 7;
    const WORDS_WITH_BACKLOG: usize = 8;
    const WORDS_WITH_DROPS: usize = 9;

    /// Construct memory information from the three fields most relevant to
    /// Unix-domain sockets.
    pub const fn new(
        sk_rcvbuf: u32,
        sk_sndbuf: u32,
        sk_wmem_queued: u32,
    ) -> Self {
        Self {
            sk_rmem_alloc: 0,
            sk_rcvbuf,
            sk_wmem_alloc: 0,
            sk_sndbuf,
            sk_forward_alloc: 0,
            sk_wmem_queued,
            sk_optmem: 0,
            backlog_queue_length: None,
            drops: None,
        }
    }

    /// Set the optional eighth `SK_MEMINFO_BACKLOG` word.
    pub const fn with_backlog_queue_length(
        mut self,
        backlog_queue_length: u32,
    ) -> Self {
        self.backlog_queue_length = Some(backlog_queue_length);
        self
    }

    /// Set the optional ninth `SK_MEMINFO_DROPS` word.
    pub const fn with_drops(mut self, drops: u32) -> Self {
        self.drops = Some(drops);
        self
    }

    /// Parse a seven-, eight-, or nine-word `UNIX_DIAG_MEMINFO` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected_lengths = [
            Self::WORDS_WITHOUT_BACKLOG * size_of::<u32>(),
            Self::WORDS_WITH_BACKLOG * size_of::<u32>(),
            Self::WORDS_WITH_DROPS * size_of::<u32>(),
        ];
        if !expected_lengths.contains(&payload.len()) {
            return Err(DecodeError::from(format!(
                "invalid UNIX_DIAG_MEMINFO length {}: expected {}, {}, or \
                 {} bytes",
                payload.len(),
                expected_lengths[0],
                expected_lengths[1],
                expected_lengths[2],
            )));
        }
        let words = payload.chunks_exact(4);
        if !words.remainder().is_empty() {
            return Err(DecodeError::from(
                "UNIX_DIAG_MEMINFO is not word-aligned",
            ));
        }
        let word = |index: usize| -> Result<u32, DecodeError> {
            words
                .clone()
                .nth(index)
                .ok_or_else(|| {
                    DecodeError::buffer_too_small(
                        payload.len(),
                        (index + 1) * size_of::<u32>(),
                    )
                })
                .and_then(parse_u32)
        };
        Ok(Self {
            sk_rmem_alloc: word(0)?,
            sk_rcvbuf: word(1)?,
            sk_wmem_alloc: word(2)?,
            sk_sndbuf: word(3)?,
            sk_forward_alloc: word(4)?,
            sk_wmem_queued: word(5)?,
            sk_optmem: word(6)?,
            backlog_queue_length: if words.len() >= Self::WORDS_WITH_BACKLOG {
                Some(word(7)?)
            } else {
                None
            },
            drops: if words.len() >= Self::WORDS_WITH_DROPS {
                Some(word(8)?)
            } else {
                None
            },
        })
    }
}

impl Emitable for MemInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.drops.is_some() && self.backlog_queue_length.is_none() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "SK_MEMINFO drops cannot be emitted without backlog",
            ));
        }
        append_u32(out, self.sk_rmem_alloc);
        append_u32(out, self.sk_rcvbuf);
        append_u32(out, self.sk_wmem_alloc);
        append_u32(out, self.sk_sndbuf);
        append_u32(out, self.sk_forward_alloc);
        append_u32(out, self.sk_wmem_queued);
        append_u32(out, self.sk_optmem);
        if let Some(backlog) = self.backlog_queue_length {
            append_u32(out, backlog);
        }
        if let Some(drops) = self.drops {
            append_u32(out, drops);
        }
        Ok(())
    }
}

impl netlink_packet_core::Nla for UnixDiagAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_value(out)
    }

    fn kind(&self) -> u16 {
        self.value.kind() | self.flags.bits()
    }
}

impl UnixDiagAttributeValue {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::UnixDiagAttributeValue::*;
        match self {
            Name(s) => s.emit_nested(out)?,
            Vfs(value) => value.emit_nested(out)?,
            Peer(value) => append_u32(out, *value),
            PendingConnections(values) => {
                for v in values.iter() {
                    append_u32(out, *v);
                }
            }
            ReceiveQueueLength(value) => value.emit_nested(out)?,
            MemInfo(value) => value.emit_nested(out)?,
            Shutdown(value) => out.push(value.bits()),
            Uid(value) => append_u32(out, *value),
            Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        use self::UnixDiagAttributeValue::*;
        match self {
            Name(_) => UNIX_DIAG_NAME,
            Vfs(_) => UNIX_DIAG_VFS,
            Peer(_) => UNIX_DIAG_PEER,
            PendingConnections(_) => UNIX_DIAG_ICONS,
            ReceiveQueueLength(_) => UNIX_DIAG_RQLEN,
            MemInfo(_) => UNIX_DIAG_MEMINFO,
            Shutdown(_) => UNIX_DIAG_SHUTDOWN,
            Uid(_) => UNIX_DIAG_UID,
            Other(attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for UnixDiagAttributeValue {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            UNIX_DIAG_NAME => Self::Name(
                UnixDiagName::parse(&payload)
                    .context("invalid UNIX_DIAG_NAME value")?,
            ),
            UNIX_DIAG_VFS => {
                let err = "invalid UNIX_DIAG_VFS value";
                Self::Vfs(Vfs::parse(payload).context(err)?)
            }
            UNIX_DIAG_PEER => Self::Peer(
                parse_u32(payload).context("invalid UNIX_DIAG_PEER value")?,
            ),
            UNIX_DIAG_ICONS => {
                if payload.len() % 4 != 0 {
                    return Err(DecodeError::from("invalid UNIX_DIAG_ICONS"));
                }
                Self::PendingConnections(
                    payload
                        .chunks_exact(4)
                        .map(parse_u32)
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
            UNIX_DIAG_RQLEN => Self::ReceiveQueueLength(
                UnixDiagReceiveQueueLength::parse(payload)
                    .context("invalid UNIX_DIAG_RQLEN value")?,
            ),
            UNIX_DIAG_MEMINFO => {
                let err = "invalid UNIX_DIAG_MEMINFO value";
                Self::MemInfo(MemInfo::parse(payload).context(err)?)
            }
            UNIX_DIAG_SHUTDOWN => {
                Self::Shutdown(ShutdownFlags::from_bits_retain(
                    parse_u8(payload)
                        .context("invalid UNIX_DIAG_SHUTDOWN value")?,
                ))
            }
            UNIX_DIAG_UID => Self::Uid(
                parse_u32(payload).context("invalid UNIX_DIAG_UID value")?,
            ),
            _ => {
                Self::Other(DefaultNla::new(buf.kind_bare(), payload.to_vec()))
            }
        })
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for UnixDiagAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = UnixDiagAttributeValue::parse(buf)
            .context("failed to parse Unix diagnostic attribute")?;
        Ok(Self { flags, value })
    }
}
