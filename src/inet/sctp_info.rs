// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned,
};

use crate::inet::InetDiagSocketAddress;

// `sctpi_state` holds the kernel's own `enum sctp_state`. The values of the
// UAPI `enum sctp_sstat_state`, used by `SCTP_STATUS`, are one higher.
const SCTP_STATE_CLOSED: u32 = 0;
const SCTP_STATE_COOKIE_WAIT: u32 = 1;
const SCTP_STATE_COOKIE_ECHOED: u32 = 2;
const SCTP_STATE_ESTABLISHED: u32 = 3;
const SCTP_STATE_SHUTDOWN_PENDING: u32 = 4;
const SCTP_STATE_SHUTDOWN_SENT: u32 = 5;
const SCTP_STATE_SHUTDOWN_RECEIVED: u32 = 6;
const SCTP_STATE_SHUTDOWN_ACK_SENT: u32 = 7;

const SCTP_INACTIVE: i32 = 0;
const SCTP_PF: i32 = 1;
const SCTP_ACTIVE: i32 = 2;
const SCTP_UNCONFIRMED: i32 = 3;
const SCTP_UNKNOWN: i32 = 0xffff;

const SCTP_SOCKET_UDP: u32 = 0;
const SCTP_SOCKET_UDP_HIGH_BANDWIDTH: u32 = 1;
const SCTP_SOCKET_TCP: u32 = 2;

const SOCKADDR_STORAGE_LEN: usize = 128;

/// State of an SCTP association (`sctpi_state`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum SctpAssociationState {
    /// `SCTP_STATE_CLOSED`
    #[default]
    Closed,
    /// `SCTP_STATE_COOKIE_WAIT`
    CookieWait,
    /// `SCTP_STATE_COOKIE_ECHOED`
    CookieEchoed,
    /// `SCTP_STATE_ESTABLISHED`
    Established,
    /// `SCTP_STATE_SHUTDOWN_PENDING`
    ShutdownPending,
    /// `SCTP_STATE_SHUTDOWN_SENT`
    ShutdownSent,
    /// `SCTP_STATE_SHUTDOWN_RECEIVED`
    ShutdownReceived,
    /// `SCTP_STATE_SHUTDOWN_ACK_SENT`
    ShutdownAckSent,
    /// A value not known to this crate.
    Other(u32),
}

impl SctpAssociationState {
    /// Convert the value emitted by the kernel.
    pub const fn from_u32(value: u32) -> Self {
        match value {
            SCTP_STATE_CLOSED => Self::Closed,
            SCTP_STATE_COOKIE_WAIT => Self::CookieWait,
            SCTP_STATE_COOKIE_ECHOED => Self::CookieEchoed,
            SCTP_STATE_ESTABLISHED => Self::Established,
            SCTP_STATE_SHUTDOWN_PENDING => Self::ShutdownPending,
            SCTP_STATE_SHUTDOWN_SENT => Self::ShutdownSent,
            SCTP_STATE_SHUTDOWN_RECEIVED => Self::ShutdownReceived,
            SCTP_STATE_SHUTDOWN_ACK_SENT => Self::ShutdownAckSent,
            value => Self::Other(value),
        }
    }

    /// Return the value emitted on the wire.
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Closed => SCTP_STATE_CLOSED,
            Self::CookieWait => SCTP_STATE_COOKIE_WAIT,
            Self::CookieEchoed => SCTP_STATE_COOKIE_ECHOED,
            Self::Established => SCTP_STATE_ESTABLISHED,
            Self::ShutdownPending => SCTP_STATE_SHUTDOWN_PENDING,
            Self::ShutdownSent => SCTP_STATE_SHUTDOWN_SENT,
            Self::ShutdownReceived => SCTP_STATE_SHUTDOWN_RECEIVED,
            Self::ShutdownAckSent => SCTP_STATE_SHUTDOWN_ACK_SENT,
            Self::Other(value) => value,
        }
    }
}

impl From<u32> for SctpAssociationState {
    fn from(value: u32) -> Self {
        Self::from_u32(value)
    }
}

impl From<SctpAssociationState> for u32 {
    fn from(value: SctpAssociationState) -> Self {
        value.as_u32()
    }
}

/// State of one path to an SCTP peer (`sctpi_p_state`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum SctpTransportState {
    /// `SCTP_INACTIVE`: the path has failed.
    #[default]
    Inactive,
    /// `SCTP_PF`: the path had timeouts, but fewer than needed to fail it.
    PotentiallyFailed,
    /// `SCTP_ACTIVE`: the path is usable.
    Active,
    /// `SCTP_UNCONFIRMED`: the peer has not confirmed the address yet.
    Unconfirmed,
    /// `SCTP_UNKNOWN`
    Unknown,
    /// A value not known to this crate.
    Other(i32),
}

impl SctpTransportState {
    /// Convert the value emitted by the kernel.
    pub const fn from_i32(value: i32) -> Self {
        match value {
            SCTP_INACTIVE => Self::Inactive,
            SCTP_PF => Self::PotentiallyFailed,
            SCTP_ACTIVE => Self::Active,
            SCTP_UNCONFIRMED => Self::Unconfirmed,
            SCTP_UNKNOWN => Self::Unknown,
            value => Self::Other(value),
        }
    }

    /// Return the value emitted on the wire.
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::Inactive => SCTP_INACTIVE,
            Self::PotentiallyFailed => SCTP_PF,
            Self::Active => SCTP_ACTIVE,
            Self::Unconfirmed => SCTP_UNCONFIRMED,
            Self::Unknown => SCTP_UNKNOWN,
            Self::Other(value) => value,
        }
    }
}

impl From<i32> for SctpTransportState {
    fn from(value: i32) -> Self {
        Self::from_i32(value)
    }
}

impl From<SctpTransportState> for i32 {
    fn from(value: SctpTransportState) -> Self {
        value.as_i32()
    }
}

/// Style of an SCTP socket (`sctpi_s_type`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum SctpSocketType {
    /// `SCTP_SOCKET_UDP`: a `SOCK_SEQPACKET` socket, which can hold several
    /// associations.
    #[default]
    OneToMany,
    /// `SCTP_SOCKET_UDP_HIGH_BANDWIDTH`: an association moved to its own
    /// socket by `sctp_peeloff()`.
    PeeledOff,
    /// `SCTP_SOCKET_TCP`: a `SOCK_STREAM` socket.
    OneToOne,
    /// A value not known to this crate.
    Other(u32),
}

impl SctpSocketType {
    /// Convert the value emitted by the kernel.
    pub const fn from_u32(value: u32) -> Self {
        match value {
            SCTP_SOCKET_UDP => Self::OneToMany,
            SCTP_SOCKET_UDP_HIGH_BANDWIDTH => Self::PeeledOff,
            SCTP_SOCKET_TCP => Self::OneToOne,
            value => Self::Other(value),
        }
    }

    /// Return the value emitted on the wire.
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::OneToMany => SCTP_SOCKET_UDP,
            Self::PeeledOff => SCTP_SOCKET_UDP_HIGH_BANDWIDTH,
            Self::OneToOne => SCTP_SOCKET_TCP,
            Self::Other(value) => value,
        }
    }
}

impl From<u32> for SctpSocketType {
    fn from(value: u32) -> Self {
        Self::from_u32(value)
    }
}

impl From<SctpSocketType> for u32 {
    fn from(value: SctpSocketType) -> Self {
        value.as_u32()
    }
}

bitflags! {
    /// Features supported by an SCTP peer (`sctpi_peer_capable`).
    ///
    /// Protocol extensions are only reported when the local endpoint
    /// enables them too. Linux before 6.4 used the bit of
    /// [`Self::RECONF`] for host name addresses and did not report
    /// [`Self::INTERLEAVING`].
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct SctpPeerCapabilities: u8 {
        /// Chunk authentication (RFC 4895).
        const AUTH = 1;
        /// Partial reliability (RFC 3758).
        const PARTIAL_RELIABILITY = 2;
        /// Dynamic address reconfiguration (RFC 5061).
        const ASCONF = 4;
        /// Stream reconfiguration (RFC 6525).
        const RECONF = 8;
        /// IPv6 addresses.
        const IPV6 = 16;
        /// IPv4 addresses.
        const IPV4 = 32;
        /// Explicit congestion notification.
        const ECN = 64;
        /// User message interleaving (RFC 8260).
        const INTERLEAVING = 128;
    }
}

bitflags! {
    /// Selective acknowledgement (SACK) state of an SCTP association
    /// (`sctpi_peer_sack`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct SctpSackFlags: u8 {
        /// The last SACK from the peer advertised a zero receive window.
        const ZERO_WINDOW_ANNOUNCED = 1;
        /// Internal SACK generation bit, which Linux keeps set.
        const SACK_GENERATION = 2;
        /// The next data from the peer is acknowledged without delay.
        const SACK_NEEDED = 4;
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
pub(crate) struct SctpInfoBuffer {
    tag: u32,
    state: u32,
    rwnd: u32,
    unackdata: u16,
    penddata: u16,
    instrms: u16,
    outstrms: u16,
    fragmentation_point: u32,
    inqueue: u32,
    outqueue: u32,
    overall_error: u32,
    max_burst: u32,
    maxseg: u32,
    peer_rwnd: u32,
    peer_tag: u32,
    peer_capable: u8,
    peer_sack: u8,
    reserved1: u16,
    isacks: u64,
    osacks: u64,
    opackets: u64,
    ipackets: u64,
    rtxchunks: u64,
    outofseqtsns: u64,
    idupchunks: u64,
    gapcnt: u64,
    ouodchunks: u64,
    iuodchunks: u64,
    oodchunks: u64,
    iodchunks: u64,
    octrlchunks: u64,
    ictrlchunks: u64,
    p_address: [u8; SOCKADDR_STORAGE_LEN],
    p_state: i32,
    p_cwnd: u32,
    p_srtt: u32,
    p_rto: u32,
    p_hbinterval: u32,
    p_pathmaxrxt: u32,
    p_sackdelay: u32,
    p_sackfreq: u32,
    p_ssthresh: u32,
    p_partial_bytes_acked: u32,
    p_flight_size: u32,
    p_error: u16,
    reserved2: u16,
    s_autoclose: u32,
    s_adaptation_ind: u32,
    s_pd_point: u32,
    s_nodelay: u8,
    s_disable_fragments: u8,
    s_v4mapped: u8,
    s_frag_interleave: u8,
    s_type: u32,
    reserved3: u32,
}

/// Decoded Linux `INET_DIAG_INFO` payload of an SCTP socket.
///
/// The Rust type models the complete Linux UAPI `struct sctp_info`
/// (368 bytes). Shorter payloads are zero-filled, and emission always writes
/// the full 368-byte layout. Bytes beyond the known layout are retained
/// verbatim in [`SctpInfo::remains`] and emitted unchanged.
///
/// # Endpoints and associations
///
/// A dump reports every SCTP socket as an endpoint, followed by one response
/// for each of its associations. Endpoints only fill the socket options, from
/// [`SctpInfo::autoclose`] on. Associations only fill the fields before it,
/// and are the only ones to report
/// [`peer_addresses`](crate::inet::InetResponse::peer_addresses).
///
/// The fields that are not filled are zero, which can look like a real value:
/// an association always shows [`SctpSocketType::OneToMany`], and an endpoint
/// always shows [`SctpAssociationState::Closed`].
///
/// Linux fills the response header of an association with SCTP states and
/// timers, which [`InetResponseHeader`](crate::inet::InetResponseHeader)
/// reads with the TCP numbering. An established association shows up there as
/// [`SynRecv`](crate::SocketState::SynRecv), so use [`SctpInfo::state`]
/// instead.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SctpInfo {
    /// Verification tag of packets received from the peer (`sctpi_tag`).
    pub local_verification_tag: u32,
    /// Association state (`sctpi_state`).
    pub state: SctpAssociationState,
    /// Receive window last advertised to the peer, in bytes
    /// (`sctpi_rwnd`).
    pub receive_window: u32,
    /// DATA chunks sent but not acknowledged (`sctpi_unackdata`).
    pub unacknowledged_chunks: u16,
    /// DATA chunks missing below the highest sequence number (TSN) received
    /// (`sctpi_penddata`).
    pub pending_chunks: u16,
    /// Number of inbound streams (`sctpi_instrms`).
    pub inbound_streams: u16,
    /// Number of outbound streams (`sctpi_outstrms`).
    pub outbound_streams: u16,
    /// `sctpi_fragmentation_point`, which Linux leaves zero. See
    /// [`SctpInfo::max_segment_size`].
    pub fragmentation_point: u32,
    /// Received packets waiting to be processed (`sctpi_inqueue`).
    pub inbound_queue: u32,
    /// DATA chunks waiting for their first transmission
    /// (`sctpi_outqueue`).
    pub outbound_queue: u32,
    /// Timeouts since the peer last responded, on any path
    /// (`sctpi_overall_error`).
    pub overall_error_count: u32,
    /// Maximum number of packets sent in one burst (`sctpi_max_burst`).
    pub max_burst: u32,
    /// Size in bytes above which messages are fragmented
    /// (`sctpi_maxseg`).
    pub max_segment_size: u32,
    /// Current estimate of the peer's receive window, in bytes
    /// (`sctpi_peer_rwnd`).
    pub peer_receive_window: u32,
    /// Verification tag of packets sent to the peer (`sctpi_peer_tag`).
    pub peer_verification_tag: u32,
    /// Features supported by the peer (`sctpi_peer_capable`).
    pub peer_capabilities: SctpPeerCapabilities,
    /// Selective acknowledgement state (`sctpi_peer_sack`).
    pub sack_flags: SctpSackFlags,
    reserved1: u16,
    /// SACK chunks received (`sctpi_isacks`).
    pub sacks_received: u64,
    /// SACK chunks sent (`sctpi_osacks`).
    pub sacks_sent: u64,
    /// Packets sent (`sctpi_opackets`).
    pub packets_sent: u64,
    /// Packets received (`sctpi_ipackets`).
    pub packets_received: u64,
    /// DATA chunks retransmitted (`sctpi_rtxchunks`).
    pub retransmitted_chunks: u64,
    /// DATA chunks ahead of the next expected sequence number (TSN)
    /// (`sctpi_outofseqtsns`).
    ///
    /// Linux only counts chunks it discarded for being too far ahead, not
    /// those that merely leave a gap.
    pub out_of_sequence_chunks: u64,
    /// Duplicate DATA chunks received (`sctpi_idupchunks`).
    pub duplicate_chunks_received: u64,
    /// Gap Ack Blocks received in SACK chunks (`sctpi_gapcnt`).
    pub gap_acks_received: u64,
    /// Unordered DATA chunks sent, without retransmissions
    /// (`sctpi_ouodchunks`).
    pub unordered_chunks_sent: u64,
    /// Unordered DATA chunks received, without duplicates
    /// (`sctpi_iuodchunks`).
    pub unordered_chunks_received: u64,
    /// Ordered DATA chunks sent, without retransmissions
    /// (`sctpi_oodchunks`).
    pub ordered_chunks_sent: u64,
    /// Ordered DATA chunks received, without duplicates
    /// (`sctpi_iodchunks`).
    pub ordered_chunks_received: u64,
    /// Control chunks sent (`sctpi_octrlchunks`).
    pub control_chunks_sent: u64,
    /// Control chunks received (`sctpi_ictrlchunks`).
    pub control_chunks_received: u64,
    /// Peer address of the primary path (`sctpi_p_address`).
    pub primary_address: InetDiagSocketAddress,
    /// State of the primary path (`sctpi_p_state`).
    pub primary_state: SctpTransportState,
    /// Congestion window of the primary path, in bytes (`sctpi_p_cwnd`).
    pub primary_congestion_window: u32,
    /// Smoothed round-trip time of the primary path (`sctpi_p_srtt`).
    ///
    /// The unit is kernel jiffies, which depends on `CONFIG_HZ`.
    pub primary_smoothed_rtt: u32,
    /// Retransmission timeout of the primary path in milliseconds
    /// (`sctpi_p_rto`).
    pub primary_retransmission_timeout: u32,
    /// Heartbeat interval of the primary path (`sctpi_p_hbinterval`).
    ///
    /// The unit is kernel jiffies, which depends on `CONFIG_HZ`.
    pub primary_heartbeat_interval: u32,
    /// Timeouts the primary path may have before it fails
    /// (`sctpi_p_pathmaxrxt`).
    pub primary_max_retransmits: u32,
    /// Delay before acknowledging data received on the primary path, in
    /// milliseconds (`sctpi_p_sackdelay`).
    pub primary_sack_delay: u32,
    /// `sctpi_p_sackfreq`, which Linux leaves zero.
    pub primary_sack_frequency: u32,
    /// Slow-start threshold of the primary path, in bytes
    /// (`sctpi_p_ssthresh`).
    pub primary_slow_start_threshold: u32,
    /// Bytes acknowledged on the primary path towards the next increase of
    /// its congestion window (`sctpi_p_partial_bytes_acked`).
    pub primary_partial_bytes_acked: u32,
    /// Bytes in flight on the primary path (`sctpi_p_flight_size`).
    pub primary_flight_size: u32,
    /// Timeouts since the peer last responded on the primary path
    /// (`sctpi_p_error`).
    pub primary_error_count: u16,
    reserved2: u16,
    /// Seconds after which an idle association is closed, or zero to keep it
    /// open (`sctpi_s_autoclose`, `SCTP_AUTOCLOSE`).
    pub autoclose: u32,
    /// Adaptation layer indication sent to peers
    /// (`sctpi_s_adaptation_ind`, `SCTP_ADAPTATION_LAYER`).
    pub adaptation_indication: u32,
    /// Bytes received of a message before its partial delivery starts
    /// (`sctpi_s_pd_point`, `SCTP_PARTIAL_DELIVERY_POINT`).
    pub partial_delivery_point: u32,
    /// Nonzero when small messages are sent without delay
    /// (`sctpi_s_nodelay`, `SCTP_NODELAY`).
    pub nodelay: u8,
    /// Nonzero when messages that need fragmentation are rejected
    /// (`sctpi_s_disable_fragments`, `SCTP_DISABLE_FRAGMENTS`).
    pub disable_fragments: u8,
    /// Nonzero when an IPv6 socket reports IPv4 peers as IPv4-mapped
    /// addresses (`sctpi_s_v4mapped`, `SCTP_I_WANT_MAPPED_V4_ADDR`).
    pub v4mapped: u8,
    /// Nonzero when messages of other associations may be received between
    /// parts of a message (`sctpi_s_frag_interleave`,
    /// `SCTP_FRAGMENT_INTERLEAVE`).
    pub fragment_interleave: u8,
    /// Style of the socket (`sctpi_s_type`).
    pub socket_type: SctpSocketType,
    reserved3: u32,
    /// Bytes beyond the current known `sctp_info` layout.
    pub remains: Vec<u8>,
}

impl SctpInfo {
    /// Construct a zero-filled current-layout value.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a `sctp_info` payload from any kernel version.
    ///
    /// Bytes missing from a shorter payload are zero-filled. Bytes beyond the
    /// current layout are retained in [`SctpInfo::remains`].
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut raw = SctpInfoBuffer::new_zeroed();
        let known_len = payload.len().min(size_of::<SctpInfoBuffer>());
        raw.as_mut_bytes()[..known_len].copy_from_slice(&payload[..known_len]);
        let remains = payload[known_len..].to_vec();

        Ok(Self {
            local_verification_tag: raw.tag,
            state: SctpAssociationState::from_u32(raw.state),
            receive_window: raw.rwnd,
            unacknowledged_chunks: raw.unackdata,
            pending_chunks: raw.penddata,
            inbound_streams: raw.instrms,
            outbound_streams: raw.outstrms,
            fragmentation_point: raw.fragmentation_point,
            inbound_queue: raw.inqueue,
            outbound_queue: raw.outqueue,
            overall_error_count: raw.overall_error,
            max_burst: raw.max_burst,
            max_segment_size: raw.maxseg,
            peer_receive_window: raw.peer_rwnd,
            peer_verification_tag: raw.peer_tag,
            peer_capabilities: SctpPeerCapabilities::from_bits_retain(
                raw.peer_capable,
            ),
            sack_flags: SctpSackFlags::from_bits_retain(raw.peer_sack),
            reserved1: raw.reserved1,
            sacks_received: raw.isacks,
            sacks_sent: raw.osacks,
            packets_sent: raw.opackets,
            packets_received: raw.ipackets,
            retransmitted_chunks: raw.rtxchunks,
            out_of_sequence_chunks: raw.outofseqtsns,
            duplicate_chunks_received: raw.idupchunks,
            gap_acks_received: raw.gapcnt,
            unordered_chunks_sent: raw.ouodchunks,
            unordered_chunks_received: raw.iuodchunks,
            ordered_chunks_sent: raw.oodchunks,
            ordered_chunks_received: raw.iodchunks,
            control_chunks_sent: raw.octrlchunks,
            control_chunks_received: raw.ictrlchunks,
            primary_address: InetDiagSocketAddress::new(raw.p_address),
            primary_state: SctpTransportState::from_i32(raw.p_state),
            primary_congestion_window: raw.p_cwnd,
            primary_smoothed_rtt: raw.p_srtt,
            primary_retransmission_timeout: raw.p_rto,
            primary_heartbeat_interval: raw.p_hbinterval,
            primary_max_retransmits: raw.p_pathmaxrxt,
            primary_sack_delay: raw.p_sackdelay,
            primary_sack_frequency: raw.p_sackfreq,
            primary_slow_start_threshold: raw.p_ssthresh,
            primary_partial_bytes_acked: raw.p_partial_bytes_acked,
            primary_flight_size: raw.p_flight_size,
            primary_error_count: raw.p_error,
            reserved2: raw.reserved2,
            autoclose: raw.s_autoclose,
            adaptation_indication: raw.s_adaptation_ind,
            partial_delivery_point: raw.s_pd_point,
            nodelay: raw.s_nodelay,
            disable_fragments: raw.s_disable_fragments,
            v4mapped: raw.s_v4mapped,
            fragment_interleave: raw.s_frag_interleave,
            socket_type: SctpSocketType::from_u32(raw.s_type),
            reserved3: raw.reserved3,
            remains,
        })
    }
}

impl From<&SctpInfo> for SctpInfoBuffer {
    fn from(value: &SctpInfo) -> Self {
        Self {
            tag: value.local_verification_tag,
            state: value.state.as_u32(),
            rwnd: value.receive_window,
            unackdata: value.unacknowledged_chunks,
            penddata: value.pending_chunks,
            instrms: value.inbound_streams,
            outstrms: value.outbound_streams,
            fragmentation_point: value.fragmentation_point,
            inqueue: value.inbound_queue,
            outqueue: value.outbound_queue,
            overall_error: value.overall_error_count,
            max_burst: value.max_burst,
            maxseg: value.max_segment_size,
            peer_rwnd: value.peer_receive_window,
            peer_tag: value.peer_verification_tag,
            peer_capable: value.peer_capabilities.bits(),
            peer_sack: value.sack_flags.bits(),
            reserved1: value.reserved1,
            isacks: value.sacks_received,
            osacks: value.sacks_sent,
            opackets: value.packets_sent,
            ipackets: value.packets_received,
            rtxchunks: value.retransmitted_chunks,
            outofseqtsns: value.out_of_sequence_chunks,
            idupchunks: value.duplicate_chunks_received,
            gapcnt: value.gap_acks_received,
            ouodchunks: value.unordered_chunks_sent,
            iuodchunks: value.unordered_chunks_received,
            oodchunks: value.ordered_chunks_sent,
            iodchunks: value.ordered_chunks_received,
            octrlchunks: value.control_chunks_sent,
            ictrlchunks: value.control_chunks_received,
            p_address: *value.primary_address.as_bytes(),
            p_state: value.primary_state.as_i32(),
            p_cwnd: value.primary_congestion_window,
            p_srtt: value.primary_smoothed_rtt,
            p_rto: value.primary_retransmission_timeout,
            p_hbinterval: value.primary_heartbeat_interval,
            p_pathmaxrxt: value.primary_max_retransmits,
            p_sackdelay: value.primary_sack_delay,
            p_sackfreq: value.primary_sack_frequency,
            p_ssthresh: value.primary_slow_start_threshold,
            p_partial_bytes_acked: value.primary_partial_bytes_acked,
            p_flight_size: value.primary_flight_size,
            p_error: value.primary_error_count,
            reserved2: value.reserved2,
            s_autoclose: value.autoclose,
            s_adaptation_ind: value.adaptation_indication,
            s_pd_point: value.partial_delivery_point,
            s_nodelay: value.nodelay,
            s_disable_fragments: value.disable_fragments,
            s_v4mapped: value.v4mapped,
            s_frag_interleave: value.fragment_interleave,
            s_type: value.socket_type.as_u32(),
            reserved3: value.reserved3,
        }
    }
}

impl Emitable for SctpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SctpInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}
