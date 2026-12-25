// SPDX-License-Identifier: MIT

use std::{iter::FromIterator, mem::size_of};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, EncodeErrorKind, ErrorContext, Nla, NlaBuffer,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::types::NlaFlags;

const NETLINK_DIAG_MEMINFO: u16 = 0;
const NETLINK_DIAG_GROUPS: u16 = 1;
const NETLINK_DIAG_RX_RING: u16 = 2;
const NETLINK_DIAG_TX_RING: u16 = 3;
const NETLINK_DIAG_FLAGS: u16 = 4;

const NDIAG_FLAG_CB_RUNNING: u32 = 1;
const NDIAG_FLAG_PKTINFO: u32 = 1 << 1;
const NDIAG_FLAG_BROADCAST_ERROR: u32 = 1 << 2;
const NDIAG_FLAG_NO_ENOBUFS: u32 = 1 << 3;
const NDIAG_FLAG_LISTEN_ALL_NSID: u32 = 1 << 4;
const NDIAG_FLAG_CAP_ACK: u32 = 1 << 5;

const NETLINK_DIAG_RING_LEN: usize = size_of::<RingInfoBuffer>();

/// Socket memory counters reported by `NETLINK_DIAG_MEMINFO`.
///
/// This uses the same `SK_MEMINFO_*` word layout as
/// `INET_DIAG_SKMEMINFO`. The backlog and drops words were added in later
/// kernels and are retained as optional fields.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
#[non_exhaustive]
pub struct MemInfo {
    /// Value of `sk_rmem_alloc`, the memory allocated for the receive queue.
    pub sk_rmem_alloc: u32,
    /// Value of `sk_rcvbuf` (`SO_RCVBUF`).
    pub sk_rcvbuf: u32,
    /// Value of `sk_wmem_alloc`, including buffer overhead for queued data.
    pub sk_wmem_alloc: u32,
    /// Value of `sk_sndbuf` (`SO_SNDBUF`).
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

    /// Construct zeroed memory counters without the optional tail words.
    pub const fn new() -> Self {
        Self {
            sk_rmem_alloc: 0,
            sk_rcvbuf: 0,
            sk_wmem_alloc: 0,
            sk_sndbuf: 0,
            sk_forward_alloc: 0,
            sk_wmem_queued: 0,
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
    ///
    /// The backlog word must also be present when emitting.
    pub const fn with_drops(mut self, drops: u32) -> Self {
        self.drops = Some(drops);
        self
    }

    /// Parse a seven-, eight-, or nine-word `NETLINK_DIAG_MEMINFO` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected_lengths = [
            Self::WORDS_WITHOUT_BACKLOG * size_of::<u32>(),
            Self::WORDS_WITH_BACKLOG * size_of::<u32>(),
            Self::WORDS_WITH_DROPS * size_of::<u32>(),
        ];
        if !expected_lengths.contains(&payload.len()) {
            return Err(DecodeError::from(format!(
                "invalid NETLINK_DIAG_MEMINFO length {}: expected {}, {}, or \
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
                "NETLINK_DIAG_MEMINFO is not word-aligned",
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

impl Default for MemInfo {
    fn default() -> Self {
        Self::new()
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

/// The multicast groups a netlink socket is subscribed to.
///
/// This is a variable-length array of 32-bit words where bit `n` in word
/// `w` represents group `w * 32 + n + 1`. Groups beyond the first 32 are
/// preserved. Group 0 is not valid and is ignored by mutation helpers.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct Groups {
    words: Vec<u32>,
}

impl Groups {
    /// Construct an empty set of multicast groups.
    pub const fn new() -> Self {
        Self { words: Vec::new() }
    }

    /// Parse a `NETLINK_DIAG_GROUPS` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        if payload.len() % size_of::<u32>() != 0 {
            return Err(DecodeError::from(format!(
                "invalid NETLINK_DIAG_GROUPS length {}: expected a multiple \
                 of {} bytes",
                payload.len(),
                size_of::<u32>()
            )));
        }
        let words = payload
            .chunks_exact(size_of::<u32>())
            .map(parse_u32)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { words })
    }

    /// Return the raw group bitmask words exactly as carried on the wire.
    pub fn as_words(&self) -> &[u32] {
        &self.words
    }

    fn index_and_offset(group: u32) -> (usize, u32) {
        let bit_index = group - 1;
        let vec_index = (bit_index / 32) as usize;
        let bit_offset = bit_index % 32;
        (vec_index, bit_offset)
    }

    fn group(vec_index: usize, bit_offset: u32) -> u32 {
        (vec_index as u32 * 32) + bit_offset + 1
    }

    fn is_bit_set(bitmask: u32, bit_offset: u32) -> bool {
        (bitmask & (1 << bit_offset)) != 0
    }

    /// Add a multicast group to the set.
    ///
    /// Group 0 is not valid and is ignored.
    pub fn add(&mut self, group: u32) {
        if group == 0 {
            return;
        }
        let (vec_index, bit_offset) = Self::index_and_offset(group);
        if vec_index >= self.words.len() {
            self.words.resize(vec_index + 1, 0);
        }
        self.words[vec_index] |= 1 << bit_offset;
    }

    /// Return whether the specified multicast group is present.
    ///
    /// Group 0 is not valid and always returns `false`.
    pub fn contains(&self, group: u32) -> bool {
        if group == 0 {
            return false;
        }
        let (vec_index, bit_offset) = Self::index_and_offset(group);
        let Some(&bitmask) = self.words.get(vec_index) else {
            return false;
        };
        Self::is_bit_set(bitmask, bit_offset)
    }

    /// Iterate over all subscribed multicast group numbers.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.words
            .iter()
            .enumerate()
            .flat_map(|(vec_index, &bitmask)| {
                (0..32).filter_map(move |bit_offset| {
                    if Self::is_bit_set(bitmask, bit_offset) {
                        Some(Self::group(vec_index, bit_offset))
                    } else {
                        None
                    }
                })
            })
    }
}

impl FromIterator<u32> for Groups {
    fn from_iter<T: IntoIterator<Item = u32>>(iter: T) -> Self {
        let mut groups = Self::new();
        for group in iter {
            groups.add(group);
        }
        groups
    }
}

impl Emitable for Groups {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for word in &self.words {
            append_u32(out, *word);
        }
        Ok(())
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
pub(crate) struct RingInfoBuffer {
    block_size: u32,
    block_nr: u32,
    frame_size: u32,
    frame_nr: u32,
}

/// Configuration details for a memory-mapped netlink ring buffer.
///
/// These attributes are reported only when ring configuration was requested
/// and the kernel predates the Linux 4.6 deprecation.
#[derive(Debug, PartialEq, Eq, Copy, Clone, Default)]
#[non_exhaustive]
pub struct RingInfo {
    /// Size in bytes of a single contiguous memory block in the ring.
    pub block_size: u32,
    /// Total number of memory blocks allocated for the ring.
    pub block_nr: u32,
    /// Maximum size in bytes of a single netlink frame within a block.
    pub frame_size: u32,
    /// Total number of frames across all blocks in the ring.
    pub frame_nr: u32,
}

impl RingInfo {
    /// Construct a ring configuration from its four UAPI fields.
    pub const fn new(
        block_size: u32,
        block_nr: u32,
        frame_size: u32,
        frame_nr: u32,
    ) -> Self {
        Self {
            block_size,
            block_nr,
            frame_size,
            frame_nr,
        }
    }

    /// Parse a `struct netlink_diag_ring` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            RingInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    NETLINK_DIAG_RING_LEN,
                )
            })?;
        Ok(Self {
            block_size: raw.block_size,
            block_nr: raw.block_nr,
            frame_size: raw.frame_size,
            frame_nr: raw.frame_nr,
        })
    }
}

impl From<&RingInfo> for RingInfoBuffer {
    fn from(value: &RingInfo) -> Self {
        Self {
            block_size: value.block_size,
            block_nr: value.block_nr,
            frame_size: value.frame_size,
            frame_nr: value.frame_nr,
        }
    }
}

impl Emitable for RingInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = RingInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

bitflags! {
    /// Internal state flags and socket options for a netlink socket reported
    /// by `NETLINK_DIAG_FLAGS`.
    ///
    /// Unknown bits are retained.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct StateFlags: u32 {
        /// A dump callback is currently running on the socket.
        const CB_RUNNING = NDIAG_FLAG_CB_RUNNING;
        /// `NETLINK_PKTINFO` is enabled (`NETLINK_DIAG_FLAGS` `PKTINFO`).
        const PKTINFO = NDIAG_FLAG_PKTINFO;
        /// Broadcast send errors are reported.
        const BROADCAST_ERROR = NDIAG_FLAG_BROADCAST_ERROR;
        /// `NETLINK_NO_ENOBUFS` is enabled.
        const NO_ENOBUFS = NDIAG_FLAG_NO_ENOBUFS;
        /// `NETLINK_LISTEN_ALL_NSID` is enabled.
        const LISTEN_ALL_NSID = NDIAG_FLAG_LISTEN_ALL_NSID;
        /// `NETLINK_CAP_ACK` is enabled.
        const CAP_ACK = NDIAG_FLAG_CAP_ACK;
    }
}

/// A netlink sock-diag attribute, including its NLA type-word flags.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NetlinkDiagAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// The decoded attribute payload.
    pub value: NetlinkDiagAttributeValue,
}

impl NetlinkDiagAttribute {
    /// Construct an attribute with no NLA flags.
    pub const fn new(value: NetlinkDiagAttributeValue) -> Self {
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

impl From<NetlinkDiagAttributeValue> for NetlinkDiagAttribute {
    fn from(value: NetlinkDiagAttributeValue) -> Self {
        Self::new(value)
    }
}

impl Default for NetlinkDiagAttribute {
    fn default() -> Self {
        Self::new(NetlinkDiagAttributeValue::default())
    }
}

/// The decoded value of a netlink sock-diag attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NetlinkDiagAttributeValue {
    /// Socket memory counters (`NETLINK_DIAG_MEMINFO`).
    MemInfo(MemInfo),
    /// Subscribed multicast groups (`NETLINK_DIAG_GROUPS`).
    Groups(Groups),
    /// Receive ring configuration (`NETLINK_DIAG_RX_RING`).
    RxRing(RingInfo),
    /// Transmit ring configuration (`NETLINK_DIAG_TX_RING`).
    TxRing(RingInfo),
    /// Socket state and option flags (`NETLINK_DIAG_FLAGS`).
    Flags(StateFlags),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for NetlinkDiagAttributeValue {
    fn default() -> Self {
        Self::Other(DefaultNla::new(NETLINK_DIAG_MEMINFO, Vec::new()))
    }
}

impl NetlinkDiagAttributeValue {
    fn kind(&self) -> u16 {
        match self {
            Self::MemInfo(_) => NETLINK_DIAG_MEMINFO,
            Self::Groups(_) => NETLINK_DIAG_GROUPS,
            Self::RxRing(_) => NETLINK_DIAG_RX_RING,
            Self::TxRing(_) => NETLINK_DIAG_TX_RING,
            Self::Flags(_) => NETLINK_DIAG_FLAGS,
            Self::Other(attribute) => attribute.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::MemInfo(value) => value.emit_nested(out),
            Self::Groups(value) => value.emit_nested(out),
            Self::RxRing(value) => value.emit_nested(out),
            Self::TxRing(value) => value.emit_nested(out),
            Self::Flags(value) => {
                append_u32(out, value.bits());
                Ok(())
            }
            Self::Other(attribute) => attribute.emit_value(out),
        }
    }
}

impl Nla for NetlinkDiagAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_value(out)
    }

    fn kind(&self) -> u16 {
        self.value.kind() | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NetlinkDiagAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let payload = buf.value();
        let value = match buf.kind_bare() {
            NETLINK_DIAG_MEMINFO => Self::parse_mem_info(payload)
                .context("invalid NETLINK_DIAG_MEMINFO value")?,
            NETLINK_DIAG_GROUPS => NetlinkDiagAttributeValue::Groups(
                Groups::parse(payload)
                    .context("invalid NETLINK_DIAG_GROUPS value")?,
            ),
            NETLINK_DIAG_RX_RING => NetlinkDiagAttributeValue::RxRing(
                RingInfo::parse(payload)
                    .context("invalid NETLINK_DIAG_RX_RING value")?,
            ),
            NETLINK_DIAG_TX_RING => NetlinkDiagAttributeValue::TxRing(
                RingInfo::parse(payload)
                    .context("invalid NETLINK_DIAG_TX_RING value")?,
            ),
            NETLINK_DIAG_FLAGS => {
                NetlinkDiagAttributeValue::Flags(StateFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid NETLINK_DIAG_FLAGS value")?,
                ))
            }
            _ => NetlinkDiagAttributeValue::Other(DefaultNla::new(
                buf.kind_bare(),
                payload.to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

impl NetlinkDiagAttribute {
    fn parse_mem_info(
        payload: &[u8],
    ) -> Result<NetlinkDiagAttributeValue, DecodeError> {
        Ok(NetlinkDiagAttributeValue::MemInfo(MemInfo::parse(payload)?))
    }
}
