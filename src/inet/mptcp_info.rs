// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned,
};

bitflags! {
    /// State of an MPTCP connection (`mptcpi_flags`).
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct MptcpInfoFlags: u32 {
        /// The connection fell back to plain TCP
        /// (`MPTCP_INFO_FLAG_FALLBACK`).
        const FALLBACK = 1 << 0;
        /// The key of the peer is known
        /// (`MPTCP_INFO_FLAG_REMOTE_KEY_RECEIVED`).
        const REMOTE_KEY_RECEIVED = 1 << 1;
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
pub(crate) struct MptcpInfoBuffer {
    subflows: u8,
    add_addr_signal: u8,
    add_addr_accepted: u8,
    subflows_max: u8,
    add_addr_signal_max: u8,
    add_addr_accepted_max: u8,
    reserved1: u16,
    flags: u32,
    token: u32,
    write_seq: u64,
    snd_una: u64,
    rcv_nxt: u64,
    local_addr_used: u8,
    local_addr_max: u8,
    csum_enabled: u8,
    reserved2: u8,
    retransmits: u32,
    bytes_retrans: u64,
    bytes_sent: u64,
    bytes_received: u64,
    bytes_acked: u64,
    subflows_total: u8,
    endp_laminar_max: u8,
    endp_fullmesh_max: u8,
    reserved3: u8,
    last_data_sent: u32,
    last_data_recv: u32,
    last_ack_recv: u32,
}

/// Decoded Linux `INET_DIAG_INFO` payload of an MPTCP socket.
///
/// The Rust type models the complete Linux UAPI `struct mptcp_info`
/// (96 bytes). Payloads from older kernels are zero-filled, and emission
/// always writes the full 96-byte layout. Bytes beyond the known layout are
/// retained verbatim in [`MptcpInfo::remains`] and emitted unchanged.
///
/// The limits (`max_*`) and the numbers of configured endpoints
/// (`*_endpoints`) are settings of the network namespace, see `ip mptcp`.
/// Linux only reports them when the kernel itself manages the paths of the
/// connection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MptcpInfo {
    /// Subflows other than the initial one (`mptcpi_subflows`).
    pub extra_subflows: u8,
    /// Addresses announced to the peer (`mptcpi_add_addr_signal`).
    pub addresses_announced: u8,
    /// Addresses announced by the peer and accepted
    /// (`mptcpi_add_addr_accepted`).
    pub addresses_accepted: u8,
    /// Limit of [`MptcpInfo::extra_subflows`] (`mptcpi_subflows_max`).
    pub max_extra_subflows: u8,
    /// Endpoints configured with the `signal` flag, which are announced to
    /// peers (`mptcpi_add_addr_signal_max`).
    pub signal_endpoints: u8,
    /// Limit of [`MptcpInfo::addresses_accepted`]
    /// (`mptcpi_add_addr_accepted_max`).
    pub max_addresses_accepted: u8,
    reserved1: u16,
    /// State of the connection (`mptcpi_flags`).
    pub flags: MptcpInfoFlags,
    /// Token that identifies the connection on this host (`mptcpi_token`).
    pub token: u32,
    /// Sequence number following the last byte queued for sending
    /// (`mptcpi_write_seq`).
    ///
    /// Zero when the caller lacks `CAP_NET_ADMIN`.
    pub write_sequence: u64,
    /// Sequence number of the oldest byte that the peer has not acknowledged
    /// (`mptcpi_snd_una`).
    ///
    /// Zero when the caller lacks `CAP_NET_ADMIN`.
    pub send_unacknowledged: u64,
    /// Sequence number of the next byte expected from the peer
    /// (`mptcpi_rcv_nxt`).
    ///
    /// Zero when the caller lacks `CAP_NET_ADMIN`.
    pub receive_next: u64,
    /// Local addresses used for extra subflows (`mptcpi_local_addr_used`).
    pub local_addresses_used: u8,
    /// Endpoints configured with the `subflow` flag, which are used to
    /// create extra subflows (`mptcpi_local_addr_max`).
    pub subflow_endpoints: u8,
    /// Nonzero when checksums protect the data (`mptcpi_csum_enabled`).
    pub checksum_enabled: u8,
    reserved2: u8,
    /// Retransmissions of the signal that ends the connection, `DATA_FIN`
    /// (`mptcpi_retransmits`).
    ///
    /// Retransmitted data is reported in [`MptcpInfo::bytes_retrans`].
    pub retransmits: u32,
    /// Data bytes retransmitted (`mptcpi_bytes_retrans`).
    pub bytes_retrans: u64,
    /// Data bytes sent, without retransmissions (`mptcpi_bytes_sent`).
    pub bytes_sent: u64,
    /// Data bytes received (`mptcpi_bytes_received`).
    pub bytes_received: u64,
    /// Data bytes acknowledged by the peer (`mptcpi_bytes_acked`).
    pub bytes_acked: u64,
    /// Subflows including the initial one (`mptcpi_subflows_total`).
    pub total_subflows: u8,
    /// Endpoints configured with the `laminar` flag
    /// (`mptcpi_endp_laminar_max`).
    pub laminar_endpoints: u8,
    /// Endpoints configured with the `fullmesh` flag
    /// (`mptcpi_endp_fullmesh_max`).
    pub fullmesh_endpoints: u8,
    reserved3: u8,
    /// Milliseconds since data was last sent (`mptcpi_last_data_sent`).
    pub last_data_sent: u32,
    /// Milliseconds since data was last received (`mptcpi_last_data_recv`).
    pub last_data_recv: u32,
    /// Milliseconds since an acknowledgement was last received
    /// (`mptcpi_last_ack_recv`).
    pub last_ack_recv: u32,
    /// Bytes beyond the current known `mptcp_info` layout.
    pub remains: Vec<u8>,
}

impl MptcpInfo {
    /// Construct a zero-filled current-layout value.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a `mptcp_info` payload from any kernel version.
    ///
    /// Bytes missing from a shorter payload are zero-filled. Bytes beyond the
    /// current layout are retained in [`MptcpInfo::remains`].
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut raw = MptcpInfoBuffer::new_zeroed();
        let known_len = payload.len().min(size_of::<MptcpInfoBuffer>());
        raw.as_mut_bytes()[..known_len].copy_from_slice(&payload[..known_len]);
        let remains = payload[known_len..].to_vec();

        Ok(Self {
            extra_subflows: raw.subflows,
            addresses_announced: raw.add_addr_signal,
            addresses_accepted: raw.add_addr_accepted,
            max_extra_subflows: raw.subflows_max,
            signal_endpoints: raw.add_addr_signal_max,
            max_addresses_accepted: raw.add_addr_accepted_max,
            reserved1: raw.reserved1,
            flags: MptcpInfoFlags::from_bits_retain(raw.flags),
            token: raw.token,
            write_sequence: raw.write_seq,
            send_unacknowledged: raw.snd_una,
            receive_next: raw.rcv_nxt,
            local_addresses_used: raw.local_addr_used,
            subflow_endpoints: raw.local_addr_max,
            checksum_enabled: raw.csum_enabled,
            reserved2: raw.reserved2,
            retransmits: raw.retransmits,
            bytes_retrans: raw.bytes_retrans,
            bytes_sent: raw.bytes_sent,
            bytes_received: raw.bytes_received,
            bytes_acked: raw.bytes_acked,
            total_subflows: raw.subflows_total,
            laminar_endpoints: raw.endp_laminar_max,
            fullmesh_endpoints: raw.endp_fullmesh_max,
            reserved3: raw.reserved3,
            last_data_sent: raw.last_data_sent,
            last_data_recv: raw.last_data_recv,
            last_ack_recv: raw.last_ack_recv,
            remains,
        })
    }
}

impl From<&MptcpInfo> for MptcpInfoBuffer {
    fn from(value: &MptcpInfo) -> Self {
        Self {
            subflows: value.extra_subflows,
            add_addr_signal: value.addresses_announced,
            add_addr_accepted: value.addresses_accepted,
            subflows_max: value.max_extra_subflows,
            add_addr_signal_max: value.signal_endpoints,
            add_addr_accepted_max: value.max_addresses_accepted,
            reserved1: value.reserved1,
            flags: value.flags.bits(),
            token: value.token,
            write_seq: value.write_sequence,
            snd_una: value.send_unacknowledged,
            rcv_nxt: value.receive_next,
            local_addr_used: value.local_addresses_used,
            local_addr_max: value.subflow_endpoints,
            csum_enabled: value.checksum_enabled,
            reserved2: value.reserved2,
            retransmits: value.retransmits,
            bytes_retrans: value.bytes_retrans,
            bytes_sent: value.bytes_sent,
            bytes_received: value.bytes_received,
            bytes_acked: value.bytes_acked,
            subflows_total: value.total_subflows,
            endp_laminar_max: value.laminar_endpoints,
            endp_fullmesh_max: value.fullmesh_endpoints,
            reserved3: value.reserved3,
            last_data_sent: value.last_data_sent,
            last_data_recv: value.last_data_recv,
            last_ack_recv: value.last_ack_recv,
        }
    }
}

impl Emitable for MptcpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = MptcpInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}
