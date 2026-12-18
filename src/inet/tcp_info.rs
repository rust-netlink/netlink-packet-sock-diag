// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned,
};

use crate::types::SocketState;

const TCP_CA_OPEN: u8 = 0;
const TCP_CA_DISORDER: u8 = 1;
const TCP_CA_CWR: u8 = 2;
const TCP_CA_RECOVERY: u8 = 3;
const TCP_CA_LOSS: u8 = 4;

const TCPI_OPT_TIMESTAMPS: u8 = 1;
const TCPI_OPT_SACK: u8 = 2;
const TCPI_OPT_WSCALE: u8 = 4;
const TCPI_OPT_ECN: u8 = 8;
const TCPI_OPT_ECN_SEEN: u8 = 16;
const TCPI_OPT_SYN_DATA: u8 = 32;
const TCPI_OPT_USEC_TS: u8 = 64;
const TCPI_OPT_TFO_CHILD: u8 = 128;

/// TCP congestion-avoidance state (`tcpi_ca_state`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum TcpCongestionState {
    /// `TCP_CA_OPEN`
    #[default]
    Open,
    /// `TCP_CA_DISORDER`
    Disorder,
    /// `TCP_CA_CWR`
    Cwr,
    /// `TCP_CA_RECOVERY`
    Recovery,
    /// `TCP_CA_LOSS`
    Loss,
    /// A value not known to this crate.
    Other(u8),
}

impl TcpCongestionState {
    /// Convert the byte emitted by the kernel.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            TCP_CA_OPEN => Self::Open,
            TCP_CA_DISORDER => Self::Disorder,
            TCP_CA_CWR => Self::Cwr,
            TCP_CA_RECOVERY => Self::Recovery,
            TCP_CA_LOSS => Self::Loss,
            value => Self::Other(value),
        }
    }

    /// Return the byte emitted on the wire.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Open => TCP_CA_OPEN,
            Self::Disorder => TCP_CA_DISORDER,
            Self::Cwr => TCP_CA_CWR,
            Self::Recovery => TCP_CA_RECOVERY,
            Self::Loss => TCP_CA_LOSS,
            Self::Other(value) => value,
        }
    }
}

impl From<u8> for TcpCongestionState {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<TcpCongestionState> for u8 {
    fn from(value: TcpCongestionState) -> Self {
        value.as_u8()
    }
}

bitflags! {
    /// TCP option flags reported in `tcpi_options`.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct TcpInfoOptions: u8 {
        /// Timestamps are enabled.
        const TIMESTAMPS = TCPI_OPT_TIMESTAMPS;
        /// SACK is enabled.
        const SACK = TCPI_OPT_SACK;
        /// Window scaling is enabled.
        const WSCALE = TCPI_OPT_WSCALE;
        /// ECN negotiation succeeded.
        const ECN = TCPI_OPT_ECN;
        /// At least one ECN-capable packet was received.
        const ECN_SEEN = TCPI_OPT_ECN_SEEN;
        /// SYN-ACK acknowledged data in SYN sent or received.
        const SYN_DATA = TCPI_OPT_SYN_DATA;
        /// Microsecond timestamp resolution is active.
        const USEC_TS = TCPI_OPT_USEC_TS;
        /// The socket is a Fast Open child.
        const TFO_CHILD = TCPI_OPT_TFO_CHILD;
    }
}

/// The packed four-bit window-scale values in `tcpi_snd_wscale` and
/// `tcpi_rcv_wscale`.
///
/// The nibble order follows the target C ABI. [`Self::from_wire`] and
/// [`Self::as_wire`] always retain the exact byte emitted by the kernel.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct TcpWindowScale {
    raw: u8,
}

impl TcpWindowScale {
    /// Construct from two four-bit scale values.
    pub const fn new(send: u8, receive: u8) -> Option<Self> {
        if send > 0x0f || receive > 0x0f {
            None
        } else {
            let raw = if cfg!(target_endian = "big") {
                (send << 4) | receive
            } else {
                send | (receive << 4)
            };
            Some(Self::from_wire(raw))
        }
    }

    /// Construct from the exact packed wire byte.
    pub const fn from_wire(raw: u8) -> Self {
        Self { raw }
    }

    /// Return the exact packed wire byte.
    pub const fn as_wire(self) -> u8 {
        self.raw
    }

    /// Return the sender window scale.
    pub const fn send(self) -> u8 {
        if cfg!(target_endian = "big") {
            self.raw >> 4
        } else {
            self.raw & 0x0f
        }
    }

    /// Return the receiver window scale.
    pub const fn receive(self) -> u8 {
        if cfg!(target_endian = "big") {
            self.raw & 0x0f
        } else {
            self.raw >> 4
        }
    }
}

/// Packed `tcpi_delivery_rate_app_limited` and
/// `tcpi_fastopen_client_fail` bits.
///
/// Bit positions follow the target C ABI, while [`Self::as_wire`] retains
/// the exact kernel byte.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct TcpDeliveryRateFlags {
    raw: u8,
}

impl TcpDeliveryRateFlags {
    /// Construct from semantic field values.
    ///
    /// Returns `None` when `fastopen_client_fail` does not fit in its
    /// two-bit wire field.
    pub fn new(app_limited: bool, fastopen_client_fail: u8) -> Option<Self> {
        Self::default()
            .with_app_limited(app_limited)
            .with_fastopen_client_fail(fastopen_client_fail)
    }

    /// Construct from the exact wire byte.
    pub const fn from_wire(raw: u8) -> Self {
        Self { raw }
    }

    /// Replace the application-limited flag while retaining every other bit.
    pub fn with_app_limited(self, app_limited: bool) -> Self {
        let mask = if cfg!(target_endian = "big") {
            0x80
        } else {
            0x01
        };
        let raw = if app_limited {
            self.raw | mask
        } else {
            self.raw & !mask
        };
        Self { raw }
    }

    /// Replace the Fast Open client failure reason while retaining every
    /// other bit.
    ///
    /// Returns `None` when the value does not fit in its two-bit wire
    /// field.
    pub fn with_fastopen_client_fail(
        self,
        fastopen_client_fail: u8,
    ) -> Option<Self> {
        if fastopen_client_fail > 0x03 {
            return None;
        }
        let (mask, shift) = if cfg!(target_endian = "big") {
            (0x60, 5)
        } else {
            (0x06, 1)
        };
        let raw = (self.raw & !mask) | ((fastopen_client_fail << shift) & mask);
        Some(Self { raw })
    }

    /// Return the exact wire byte.
    pub const fn as_wire(self) -> u8 {
        self.raw
    }

    /// Return whether goodput was measured while application-limited.
    pub const fn app_limited(self) -> bool {
        if cfg!(target_endian = "big") {
            self.raw & 0x80 != 0
        } else {
            self.raw & 0x01 != 0
        }
    }

    /// Return the two-bit Fast Open client failure reason.
    pub const fn fastopen_client_fail(self) -> u8 {
        if cfg!(target_endian = "big") {
            (self.raw >> 5) & 0x03
        } else {
            (self.raw >> 1) & 0x03
        }
    }

    /// Return bits reserved by the current UAPI.
    pub const fn reserved_bits(self) -> u8 {
        if cfg!(target_endian = "big") {
            self.raw & 0x1f
        } else {
            self.raw & 0xf8
        }
    }
}

/// Packed ECN and Accurate ECN fields at the end of current `tcp_info`.
///
/// Bit positions follow the target C ABI, while [`Self::as_wire`] retains
/// the exact kernel word.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct TcpEcnOptions {
    raw: u32,
}

impl TcpEcnOptions {
    /// Construct from semantic field values.
    ///
    /// Returns `None` when any value does not fit in its wire field.
    pub fn new(
        ecn_mode: u8,
        accecn_opt_seen: u8,
        accecn_fail_mode: u8,
        options2: u32,
    ) -> Option<Self> {
        Self::default()
            .with_ecn_mode(ecn_mode)?
            .with_accecn_opt_seen(accecn_opt_seen)?
            .with_accecn_fail_mode(accecn_fail_mode)?
            .with_options2(options2)
    }

    /// Construct from the exact wire word.
    pub const fn from_wire(raw: u32) -> Self {
        Self { raw }
    }

    /// Replace the ECN mode while retaining every other bit.
    ///
    /// Returns `None` when the value does not fit in its two-bit wire
    /// field.
    pub fn with_ecn_mode(self, ecn_mode: u8) -> Option<Self> {
        if ecn_mode > 0x03 {
            return None;
        }
        let (mask, shift) = if cfg!(target_endian = "big") {
            (0xc000_0000, 30)
        } else {
            (0x0000_0003, 0)
        };
        let raw = (self.raw & !mask) | ((u32::from(ecn_mode) << shift) & mask);
        Some(Self { raw })
    }

    /// Replace the Accurate ECN option-seen state while retaining every
    /// other bit.
    ///
    /// Returns `None` when the value does not fit in its two-bit wire
    /// field.
    pub fn with_accecn_opt_seen(self, accecn_opt_seen: u8) -> Option<Self> {
        if accecn_opt_seen > 0x03 {
            return None;
        }
        let (mask, shift) = if cfg!(target_endian = "big") {
            (0x3000_0000, 28)
        } else {
            (0x0000_000c, 2)
        };
        let raw =
            (self.raw & !mask) | ((u32::from(accecn_opt_seen) << shift) & mask);
        Some(Self { raw })
    }

    /// Replace the Accurate ECN failure mode while retaining every other
    /// bit.
    ///
    /// Returns `None` when the value does not fit in its four-bit wire
    /// field.
    pub fn with_accecn_fail_mode(self, accecn_fail_mode: u8) -> Option<Self> {
        if accecn_fail_mode > 0x0f {
            return None;
        }
        let (mask, shift) = if cfg!(target_endian = "big") {
            (0x0f00_0000, 24)
        } else {
            (0x0000_00f0, 4)
        };
        let raw = (self.raw & !mask)
            | ((u32::from(accecn_fail_mode) << shift) & mask);
        Some(Self { raw })
    }

    /// Replace the remaining 24 option bits while retaining every other bit.
    ///
    /// Returns `None` when the value does not fit in 24 bits.
    pub fn with_options2(self, options2: u32) -> Option<Self> {
        if options2 > 0x00ff_ffff {
            return None;
        }
        let (mask, shift) = if cfg!(target_endian = "big") {
            (0x00ff_ffff, 0)
        } else {
            (0xffff_ff00, 8)
        };
        let raw = (self.raw & !mask) | ((options2 << shift) & mask);
        Some(Self { raw })
    }

    /// Return the exact wire word.
    pub const fn as_wire(self) -> u32 {
        self.raw
    }

    /// Return the two-bit ECN mode.
    pub const fn ecn_mode(self) -> u8 {
        if cfg!(target_endian = "big") {
            ((self.raw >> 30) & 0x03) as u8
        } else {
            (self.raw & 0x03) as u8
        }
    }

    /// Return the two-bit Accurate ECN option-seen state.
    pub const fn accecn_opt_seen(self) -> u8 {
        if cfg!(target_endian = "big") {
            ((self.raw >> 28) & 0x03) as u8
        } else {
            ((self.raw >> 2) & 0x03) as u8
        }
    }

    /// Return the four-bit Accurate ECN failure mode.
    pub const fn accecn_fail_mode(self) -> u8 {
        if cfg!(target_endian = "big") {
            ((self.raw >> 24) & 0x0f) as u8
        } else {
            ((self.raw >> 4) & 0x0f) as u8
        }
    }

    /// Return the remaining 24 option bits.
    pub const fn options2(self) -> u32 {
        if cfg!(target_endian = "big") {
            self.raw & 0x00ff_ffff
        } else {
            self.raw >> 8
        }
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
pub(crate) struct TcpInfoBuffer {
    state: u8,
    ca_state: u8,
    retransmits: u8,
    probes: u8,
    backoff: u8,
    options: u8,
    wscale: u8,
    delivery_rate_flags: u8,
    rto: u32,
    ato: u32,
    snd_mss: u32,
    rcv_mss: u32,
    unacked: u32,
    sacked: u32,
    lost: u32,
    retrans: u32,
    fackets: u32,
    last_data_sent: u32,
    last_ack_sent: u32,
    last_data_recv: u32,
    last_ack_recv: u32,
    pmtu: u32,
    rcv_ssthresh: u32,
    rtt: u32,
    rttvar: u32,
    snd_ssthresh: u32,
    snd_cwnd: u32,
    advmss: u32,
    reordering: u32,
    rcv_rtt: u32,
    rcv_space: u32,
    total_retrans: u32,
    pacing_rate: u64,
    max_pacing_rate: u64,
    bytes_acked: u64,
    bytes_received: u64,
    segs_out: u32,
    segs_in: u32,
    notsent_bytes: u32,
    min_rtt: u32,
    data_segs_in: u32,
    data_segs_out: u32,
    delivery_rate: u64,
    busy_time: u64,
    rwnd_limited: u64,
    sndbuf_limited: u64,
    delivered: u32,
    delivered_ce: u32,
    bytes_sent: u64,
    bytes_retrans: u64,
    dsack_dups: u32,
    reord_seen: u32,
    rcv_ooopack: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    rehash: u32,
    total_rto: u16,
    total_rto_recoveries: u16,
    total_rto_time: u32,
    received_ce: u32,
    delivered_e1_bytes: u32,
    delivered_e0_bytes: u32,
    delivered_ce_bytes: u32,
    received_e1_bytes: u32,
    received_e0_bytes: u32,
    received_ce_bytes: u32,
    ecn_options: u32,
}

/// Decoded Linux `INET_DIAG_INFO` payload.
///
/// The Rust type models the complete current Linux UAPI `struct tcp_info`
/// (280 bytes). Payloads from older kernels are zero-filled for fields that
/// did not exist yet, matching the stats-struct behavior in
/// `netlink-packet-route`, and emission always writes the full 280-byte
/// layout. Bytes beyond the known layout are retained verbatim in
/// [`TcpInfo::remains`] and emitted unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct TcpInfo {
    /// TCP connection state.
    pub state: SocketState,
    /// TCP congestion-avoidance state.
    pub ca_state: TcpCongestionState,
    /// Retransmits since the last ACK.
    pub retransmits: u8,
    /// Window or keep-alive probes sent.
    pub probes: u8,
    /// Retransmission backoff count.
    pub backoff: u8,
    /// TCP options reported by `TCPI_OPT_*`.
    pub options: TcpInfoOptions,
    /// Packed send and receive window scales.
    pub wscale: TcpWindowScale,
    /// Delivery-rate application-limited flag and Fast Open failure reason.
    pub delivery_rate_flags: TcpDeliveryRateFlags,
    /// Retransmission timeout in microseconds.
    pub rto: u32,
    /// Delayed ACK timeout in microseconds.
    pub ato: u32,
    /// Sender maximum segment size.
    pub snd_mss: u32,
    /// Peer maximum segment size.
    pub rcv_mss: u32,
    /// Unacknowledged segments.
    pub unacked: u32,
    /// SACKed segments.
    pub sacked: u32,
    /// Lost segments.
    pub lost: u32,
    /// Currently retransmitted segments.
    pub retrans: u32,
    /// FACKed segments.
    pub fackets: u32,
    /// Time since last data was sent.
    pub last_data_sent: u32,
    /// Time since last ACK was sent.
    pub last_ack_sent: u32,
    /// Time since data was last received.
    pub last_data_recv: u32,
    /// Time since an ACK was last received.
    pub last_ack_recv: u32,
    /// Path MTU.
    pub pmtu: u32,
    /// Receiver slow-start threshold.
    pub rcv_ssthresh: u32,
    /// Smoothed round-trip time in microseconds.
    pub rtt: u32,
    /// Round-trip time variance.
    pub rttvar: u32,
    /// Sender slow-start threshold.
    pub snd_ssthresh: u32,
    /// Sender congestion window.
    pub snd_cwnd: u32,
    /// MSS advertised to the peer.
    pub advmss: u32,
    /// Reordering metric.
    pub reordering: u32,
    /// Receiver round-trip time estimate.
    pub rcv_rtt: u32,
    /// Receiver advertised window estimate.
    pub rcv_space: u32,
    /// Total retransmissions during the socket lifetime.
    pub total_retrans: u32,
    /// Pacing rate in bytes per second.
    pub pacing_rate: u64,
    /// Maximum pacing rate in bytes per second.
    pub max_pacing_rate: u64,
    /// RFC 4898 bytes acknowledged.
    pub bytes_acked: u64,
    /// RFC 4898 bytes received.
    pub bytes_received: u64,
    /// RFC 4898 segments sent.
    pub segs_out: u32,
    /// RFC 4898 segments received.
    pub segs_in: u32,
    /// Bytes in the write queue not yet sent.
    pub notsent_bytes: u32,
    /// Minimum observed RTT.
    pub min_rtt: u32,
    /// RFC 4898 data segments received.
    pub data_segs_in: u32,
    /// RFC 4898 data segments sent.
    pub data_segs_out: u32,
    /// Most recent delivery rate in bytes per second.
    pub delivery_rate: u64,
    /// Microseconds busy sending data.
    pub busy_time: u64,
    /// Microseconds limited by the receive window.
    pub rwnd_limited: u64,
    /// Microseconds limited by the send buffer.
    pub sndbuf_limited: u64,
    /// Segments delivered.
    pub delivered: u32,
    /// CE-marked segments delivered.
    pub delivered_ce: u32,
    /// RFC 4898 data bytes sent.
    pub bytes_sent: u64,
    /// RFC 4898 data bytes retransmitted.
    pub bytes_retrans: u64,
    /// DSACK duplicate count.
    pub dsack_dups: u32,
    /// Reordering events observed.
    pub reord_seen: u32,
    /// Out-of-order packets received.
    pub rcv_ooopack: u32,
    /// Peer receive window after scaling.
    pub snd_wnd: u32,
    /// Local receive window after scaling.
    pub rcv_wnd: u32,
    /// PLB or timeout-triggered rehash attempts.
    pub rehash: u32,
    /// RTO timeouts observed.
    pub total_rto: u16,
    /// RTO recoveries observed.
    pub total_rto_recoveries: u16,
    /// Time spent in RTO recovery in milliseconds.
    pub total_rto_time: u32,
    /// CE-marked segments received.
    pub received_ce: u32,
    /// Accurate ECN E1-marked bytes delivered.
    pub delivered_e1_bytes: u32,
    /// Accurate ECN E0-marked bytes delivered.
    pub delivered_e0_bytes: u32,
    /// Accurate ECN CE-marked bytes delivered.
    pub delivered_ce_bytes: u32,
    /// Accurate ECN E1-marked bytes received.
    pub received_e1_bytes: u32,
    /// Accurate ECN E0-marked bytes received.
    pub received_e0_bytes: u32,
    /// Accurate ECN CE-marked bytes received.
    pub received_ce_bytes: u32,
    /// Packed ECN mode, Accurate ECN state, and option bits.
    pub ecn_options: TcpEcnOptions,
    /// Bytes beyond the current known `tcp_info` layout.
    pub remains: Vec<u8>,
}

impl TcpInfo {
    /// Construct a zero-filled current-layout value.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a `tcp_info` payload from any kernel version.
    ///
    /// Bytes missing from an older payload are zero-filled. Bytes beyond the
    /// current layout are retained in [`TcpInfo::remains`].
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut raw = TcpInfoBuffer::new_zeroed();
        let known_len = payload.len().min(size_of::<TcpInfoBuffer>());
        raw.as_mut_bytes()[..known_len].copy_from_slice(&payload[..known_len]);
        let remains = payload[known_len..].to_vec();

        Ok(Self {
            state: SocketState::from(raw.state),
            ca_state: TcpCongestionState::from_u8(raw.ca_state),
            retransmits: raw.retransmits,
            probes: raw.probes,
            backoff: raw.backoff,
            options: TcpInfoOptions::from_bits_retain(raw.options),
            wscale: TcpWindowScale::from_wire(raw.wscale),
            delivery_rate_flags: TcpDeliveryRateFlags::from_wire(
                raw.delivery_rate_flags,
            ),
            rto: raw.rto,
            ato: raw.ato,
            snd_mss: raw.snd_mss,
            rcv_mss: raw.rcv_mss,
            unacked: raw.unacked,
            sacked: raw.sacked,
            lost: raw.lost,
            retrans: raw.retrans,
            fackets: raw.fackets,
            last_data_sent: raw.last_data_sent,
            last_ack_sent: raw.last_ack_sent,
            last_data_recv: raw.last_data_recv,
            last_ack_recv: raw.last_ack_recv,
            pmtu: raw.pmtu,
            rcv_ssthresh: raw.rcv_ssthresh,
            rtt: raw.rtt,
            rttvar: raw.rttvar,
            snd_ssthresh: raw.snd_ssthresh,
            snd_cwnd: raw.snd_cwnd,
            advmss: raw.advmss,
            reordering: raw.reordering,
            rcv_rtt: raw.rcv_rtt,
            rcv_space: raw.rcv_space,
            total_retrans: raw.total_retrans,
            pacing_rate: raw.pacing_rate,
            max_pacing_rate: raw.max_pacing_rate,
            bytes_acked: raw.bytes_acked,
            bytes_received: raw.bytes_received,
            segs_out: raw.segs_out,
            segs_in: raw.segs_in,
            notsent_bytes: raw.notsent_bytes,
            min_rtt: raw.min_rtt,
            data_segs_in: raw.data_segs_in,
            data_segs_out: raw.data_segs_out,
            delivery_rate: raw.delivery_rate,
            busy_time: raw.busy_time,
            rwnd_limited: raw.rwnd_limited,
            sndbuf_limited: raw.sndbuf_limited,
            delivered: raw.delivered,
            delivered_ce: raw.delivered_ce,
            bytes_sent: raw.bytes_sent,
            bytes_retrans: raw.bytes_retrans,
            dsack_dups: raw.dsack_dups,
            reord_seen: raw.reord_seen,
            rcv_ooopack: raw.rcv_ooopack,
            snd_wnd: raw.snd_wnd,
            rcv_wnd: raw.rcv_wnd,
            rehash: raw.rehash,
            total_rto: raw.total_rto,
            total_rto_recoveries: raw.total_rto_recoveries,
            total_rto_time: raw.total_rto_time,
            received_ce: raw.received_ce,
            delivered_e1_bytes: raw.delivered_e1_bytes,
            delivered_e0_bytes: raw.delivered_e0_bytes,
            delivered_ce_bytes: raw.delivered_ce_bytes,
            received_e1_bytes: raw.received_e1_bytes,
            received_e0_bytes: raw.received_e0_bytes,
            received_ce_bytes: raw.received_ce_bytes,
            ecn_options: TcpEcnOptions::from_wire(raw.ecn_options),
            remains,
        })
    }
}

impl From<&TcpInfo> for TcpInfoBuffer {
    fn from(value: &TcpInfo) -> Self {
        Self {
            state: value.state.into(),
            ca_state: value.ca_state.as_u8(),
            retransmits: value.retransmits,
            probes: value.probes,
            backoff: value.backoff,
            options: value.options.bits(),
            wscale: value.wscale.as_wire(),
            delivery_rate_flags: value.delivery_rate_flags.as_wire(),
            rto: value.rto,
            ato: value.ato,
            snd_mss: value.snd_mss,
            rcv_mss: value.rcv_mss,
            unacked: value.unacked,
            sacked: value.sacked,
            lost: value.lost,
            retrans: value.retrans,
            fackets: value.fackets,
            last_data_sent: value.last_data_sent,
            last_ack_sent: value.last_ack_sent,
            last_data_recv: value.last_data_recv,
            last_ack_recv: value.last_ack_recv,
            pmtu: value.pmtu,
            rcv_ssthresh: value.rcv_ssthresh,
            rtt: value.rtt,
            rttvar: value.rttvar,
            snd_ssthresh: value.snd_ssthresh,
            snd_cwnd: value.snd_cwnd,
            advmss: value.advmss,
            reordering: value.reordering,
            rcv_rtt: value.rcv_rtt,
            rcv_space: value.rcv_space,
            total_retrans: value.total_retrans,
            pacing_rate: value.pacing_rate,
            max_pacing_rate: value.max_pacing_rate,
            bytes_acked: value.bytes_acked,
            bytes_received: value.bytes_received,
            segs_out: value.segs_out,
            segs_in: value.segs_in,
            notsent_bytes: value.notsent_bytes,
            min_rtt: value.min_rtt,
            data_segs_in: value.data_segs_in,
            data_segs_out: value.data_segs_out,
            delivery_rate: value.delivery_rate,
            busy_time: value.busy_time,
            rwnd_limited: value.rwnd_limited,
            sndbuf_limited: value.sndbuf_limited,
            delivered: value.delivered,
            delivered_ce: value.delivered_ce,
            bytes_sent: value.bytes_sent,
            bytes_retrans: value.bytes_retrans,
            dsack_dups: value.dsack_dups,
            reord_seen: value.reord_seen,
            rcv_ooopack: value.rcv_ooopack,
            snd_wnd: value.snd_wnd,
            rcv_wnd: value.rcv_wnd,
            rehash: value.rehash,
            total_rto: value.total_rto,
            total_rto_recoveries: value.total_rto_recoveries,
            total_rto_time: value.total_rto_time,
            received_ce: value.received_ce,
            delivered_e1_bytes: value.delivered_e1_bytes,
            delivered_e0_bytes: value.delivered_e0_bytes,
            delivered_ce_bytes: value.delivered_ce_bytes,
            received_e1_bytes: value.received_e1_bytes,
            received_e0_bytes: value.received_e0_bytes,
            received_ce_bytes: value.received_ce_bytes,
            ecn_options: value.ecn_options.as_wire(),
        }
    }
}

impl Emitable for TcpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TcpInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::{
        TcpCongestionState, TcpDeliveryRateFlags, TcpEcnOptions, TcpInfoBuffer,
        TcpInfoOptions, TcpWindowScale,
    };

    #[test]
    fn buffer_matches_current_uapi_size() {
        assert_eq!(size_of::<TcpInfoBuffer>(), 280);
    }

    #[test]
    fn packed_fields_preserve_all_bits() {
        let scale_wire = if cfg!(target_endian = "big") {
            0x70
        } else {
            0x07
        };
        let scale = TcpWindowScale::from_wire(scale_wire);
        assert_eq!(scale.send(), 7);
        assert_eq!(scale.receive(), 0);
        assert_eq!(TcpWindowScale::new(7, 0).unwrap().as_wire(), scale_wire);
        assert_eq!(TcpWindowScale::new(10, 16), None);

        let rate_wire = if cfg!(target_endian = "big") {
            0xdf
        } else {
            0xfd
        };
        let rate = TcpDeliveryRateFlags::from_wire(rate_wire);
        assert!(rate.app_limited());
        assert_eq!(rate.fastopen_client_fail(), 2);
        assert_eq!(
            rate.reserved_bits(),
            if cfg!(target_endian = "big") {
                0x1f
            } else {
                0xf8
            }
        );

        let ecn_wire = if cfg!(target_endian = "big") {
            0xe712_3456
        } else {
            0x1234_567b
        };
        let ecn = TcpEcnOptions::from_wire(ecn_wire);
        assert_eq!(ecn.ecn_mode(), 3);
        assert_eq!(ecn.accecn_opt_seen(), 2);
        assert_eq!(ecn.accecn_fail_mode(), 7);
        assert_eq!(ecn.options2(), 0x0012_3456);

        let options = TcpInfoOptions::from_bits_retain(0xff);
        assert_eq!(options.bits(), 0xff);
        assert_eq!(TcpCongestionState::from(4).as_u8(), 4);
        assert_eq!(
            TcpCongestionState::from(0xfe),
            TcpCongestionState::Other(0xfe)
        );
    }

    #[test]
    fn semantic_packed_field_builders_preserve_other_bits() {
        let delivery_rate = TcpDeliveryRateFlags::new(true, 2).unwrap();
        assert!(delivery_rate.app_limited());
        assert_eq!(delivery_rate.fastopen_client_fail(), 2);
        assert_eq!(delivery_rate.reserved_bits(), 0);
        assert_eq!(
            delivery_rate.as_wire(),
            if cfg!(target_endian = "big") {
                0xc0
            } else {
                0x05
            }
        );

        let with_reserved = TcpDeliveryRateFlags::from_wire(0xff);
        let updated = with_reserved
            .with_app_limited(false)
            .with_fastopen_client_fail(1)
            .unwrap();
        assert!(!updated.app_limited());
        assert_eq!(updated.fastopen_client_fail(), 1);
        assert_eq!(updated.reserved_bits(), with_reserved.reserved_bits());
        assert!(TcpDeliveryRateFlags::new(true, 4).is_none());
        assert!(with_reserved.with_fastopen_client_fail(4).is_none());

        let ecn = TcpEcnOptions::new(3, 2, 7, 0x0012_3456).unwrap();
        assert_eq!(ecn.ecn_mode(), 3);
        assert_eq!(ecn.accecn_opt_seen(), 2);
        assert_eq!(ecn.accecn_fail_mode(), 7);
        assert_eq!(ecn.options2(), 0x0012_3456);
        assert_eq!(
            ecn.as_wire(),
            if cfg!(target_endian = "big") {
                0xe712_3456
            } else {
                0x1234_567b
            }
        );

        let updated = ecn
            .with_ecn_mode(0)
            .unwrap()
            .with_accecn_opt_seen(1)
            .unwrap()
            .with_accecn_fail_mode(4)
            .unwrap()
            .with_options2(0x00ab_cdef)
            .unwrap();
        assert_eq!(updated.ecn_mode(), 0);
        assert_eq!(updated.accecn_opt_seen(), 1);
        assert_eq!(updated.accecn_fail_mode(), 4);
        assert_eq!(updated.options2(), 0x00ab_cdef);

        assert!(ecn.with_ecn_mode(4).is_none());
        assert!(ecn.with_accecn_opt_seen(4).is_none());
        assert!(ecn.with_accecn_fail_mode(16).is_none());
        assert!(ecn.with_options2(0x0100_0000).is_none());
        assert!(TcpEcnOptions::new(3, 2, 7, 0x0100_0000).is_none());
    }
}
