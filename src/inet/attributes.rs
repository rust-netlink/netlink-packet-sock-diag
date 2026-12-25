// SPDX-License-Identifier: MIT

use std::{
    convert::TryFrom,
    ffi::CStr,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use bitflags::bitflags;
use netlink_packet_core::{
    append_u16, append_u32, append_u64, parse_u16, parse_u32, parse_u64,
    parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeErrorKind,
    ErrorContext, IpProtocol, Nla, NlaBuffer, NlasIterator, Parseable,
    ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    inet::{mptcp_info::MptcpInfo, sctp_info::SctpInfo, tcp_info::TcpInfo},
    types::{AddressFamily, NlaFlags, ShutdownFlags},
    SockDiagParseContext,
};

use netlink_packet_core::{append_bytes, EncodeError};

const INET_DIAG_NONE: u16 = 0;
const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_VEGASINFO: u16 = 3;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_TOS: u16 = 5;
const INET_DIAG_TCLASS: u16 = 6;
const INET_DIAG_SKMEMINFO: u16 = 7;
const INET_DIAG_SHUTDOWN: u16 = 8;
const INET_DIAG_DCTCPINFO: u16 = 9;
const INET_DIAG_PROTOCOL: u16 = 10;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_LOCALS: u16 = 12;
const INET_DIAG_PEERS: u16 = 13;
const INET_DIAG_PAD: u16 = 14;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_BBRINFO: u16 = 16;
const INET_DIAG_CLASS_ID: u16 = 17;
const INET_DIAG_MD5SIG: u16 = 18;
const INET_DIAG_ULP_INFO: u16 = 19;
const INET_DIAG_SK_BPF_STORAGES: u16 = 20;
const INET_DIAG_CGROUP_ID: u16 = 21;
const INET_DIAG_SOCKOPT: u16 = 22;

const INET_ULP_INFO_UNSPEC: u16 = 0;
const INET_ULP_INFO_NAME: u16 = 1;
const INET_ULP_INFO_TLS: u16 = 2;
const INET_ULP_INFO_MPTCP: u16 = 3;

const INET_ULP_TLS_UNSPEC: u16 = 0;
const INET_ULP_TLS_VERSION: u16 = 1;
const INET_ULP_TLS_CIPHER: u16 = 2;
const INET_ULP_TLS_TXCONF: u16 = 3;
const INET_ULP_TLS_RXCONF: u16 = 4;
const INET_ULP_TLS_ZC_RO_TX: u16 = 5;
const INET_ULP_TLS_RX_NO_PAD: u16 = 6;
const INET_ULP_TLS_TX_MAX_PAYLOAD_LEN: u16 = 7;

const MPTCP_SUBFLOW_ATTR_UNSPEC: u16 = 0;
const MPTCP_SUBFLOW_ATTR_TOKEN_REM: u16 = 1;
const MPTCP_SUBFLOW_ATTR_TOKEN_LOC: u16 = 2;
const MPTCP_SUBFLOW_ATTR_RELWRITE_SEQ: u16 = 3;
const MPTCP_SUBFLOW_ATTR_MAP_SEQ: u16 = 4;
const MPTCP_SUBFLOW_ATTR_MAP_SFSEQ: u16 = 5;
const MPTCP_SUBFLOW_ATTR_SSN_OFFSET: u16 = 6;
const MPTCP_SUBFLOW_ATTR_MAP_DATALEN: u16 = 7;
const MPTCP_SUBFLOW_ATTR_FLAGS: u16 = 8;
const MPTCP_SUBFLOW_ATTR_ID_REM: u16 = 9;
const MPTCP_SUBFLOW_ATTR_ID_LOC: u16 = 10;
const MPTCP_SUBFLOW_ATTR_PAD: u16 = 11;

const TLS_VERSION_1_2: u16 = 0x0303;
const TLS_VERSION_1_3: u16 = 0x0304;
const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_AES_CCM_128: u16 = 53;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;
const TLS_CIPHER_SM4_GCM: u16 = 55;
const TLS_CIPHER_SM4_CCM: u16 = 56;
const TLS_CIPHER_ARIA_GCM_128: u16 = 57;
const TLS_CIPHER_ARIA_GCM_256: u16 = 58;
const TLS_CONF_BASE: u16 = 1;
const TLS_CONF_SW: u16 = 2;
const TLS_CONF_HW: u16 = 3;
const TLS_CONF_HW_RECORD: u16 = 4;

const SK_DIAG_BPF_STORAGE_REP_NONE: u16 = 0;
const SK_DIAG_BPF_STORAGE: u16 = 1;
const SK_DIAG_BPF_STORAGE_PAD: u16 = 1;
const SK_DIAG_BPF_STORAGE_MAP_ID: u16 = 2;
const SK_DIAG_BPF_STORAGE_MAP_VALUE: u16 = 3;

const TCP_CA_NAME_MAX_WITH_NUL: usize = 16;
const TCP_ULP_NAME_MAX_WITH_NUL: usize = 16;
const INET_DIAG_SOCKADDR_STORAGE_LEN: usize = 128;
const TCP_MD5SIG_MAXKEYLEN: usize = 80;

fn parse_utf8_c_string(
    payload: &[u8],
    max_with_nul: usize,
    field: &str,
) -> Result<String, DecodeError> {
    if payload.len() > max_with_nul {
        return Err(DecodeError::from(format!(
            "{field} is too long: {} bytes including NUL, maximum is \
             {max_with_nul}",
            payload.len()
        )));
    }
    let cstr = CStr::from_bytes_with_nul(payload)
        .map_err(|err| DecodeError::from(format!("invalid {field}: {err}")))?;
    let value = cstr.to_str().map_err(|err| {
        DecodeError::from(format!("{field} is not UTF-8: {err}"))
    })?;
    Ok(value.to_owned())
}

fn validate_utf8_c_string(
    value: &str,
    max_with_nul: usize,
    field: &str,
) -> Result<(), EncodeError> {
    if value.as_bytes().contains(&0) {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!("{field} contains an embedded NUL byte"),
        ));
    }
    if value.len() + 1 > max_with_nul {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "{field} is too long: {} bytes with NUL, maximum is \
                 {max_with_nul}",
                value.len() + 1
            ),
        ));
    }
    Ok(())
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
pub(crate) struct LegacyMemInfoBuffer {
    receive_queue: u32,
    bottom_send_queue: u32,
    cache: u32,
    send_queue: u32,
}

/// In recent Linux kernels, this NLA is not used anymore to report
/// AF_INET and AF_INET6 sockets memory information. See [`MemInfo`]
/// instead.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct LegacyMemInfo {
    /// Amount of data in the receive queue.
    pub receive_queue: u32,
    /// Amount of data that is queued by TCP but not yet sent.
    pub bottom_send_queue: u32,
    /// Amount of memory scheduled for future use (TCP only).
    pub cache: u32,
    /// Amount of data in the send queue.
    pub send_queue: u32,
}

impl LegacyMemInfo {
    /// Construct legacy memory counters from the receive and send queues.
    pub fn new(receive_queue: u32, send_queue: u32) -> Self {
        Self {
            receive_queue,
            bottom_send_queue: 0,
            cache: 0,
            send_queue,
        }
    }

    /// Parse the four-word `struct inet_diag_meminfo` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            LegacyMemInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<LegacyMemInfoBuffer>(),
                )
            })?;
        Ok(Self {
            receive_queue: raw.receive_queue,
            bottom_send_queue: raw.bottom_send_queue,
            cache: raw.cache,
            send_queue: raw.send_queue,
        })
    }
}

impl From<&LegacyMemInfo> for LegacyMemInfoBuffer {
    fn from(value: &LegacyMemInfo) -> Self {
        Self {
            receive_queue: value.receive_queue,
            bottom_send_queue: value.bottom_send_queue,
            cache: value.cache,
            send_queue: value.send_queue,
        }
    }
}

impl Emitable for LegacyMemInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = LegacyMemInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// Socket memory information. To understand this information, one
/// must understand how the memory allocated for the send and receive
/// queues of a socket is managed.
///
/// # Warning
///
/// This data structure is not well documented. The explanations given
/// here are the results of my personal research on this topic, but I
/// am by no mean an expert in Linux networking, so take this
/// documentation with a huge grain of salt. Please report any error
/// you may notice. Here are the references I used:
///
/// - [a short introduction to `sk_buff`, the struct used in the kernel to store
///   packets](https://wiki.linuxfoundation.org/networking/sk_buff)
/// - [vger.kernel.org has a lot of documentation about the low level network stack APIs](http://vger.kernel.org/~davem/skb_data.html)
/// - [thorough high level explanation of buffering in the network stack](https://www.coverfire.com/articles/queueing-in-the-linux-network-stack/)
/// - [understanding the backlog queue](http://veithen.io/2014/01/01/how-tcp-backlog-works-in-linux.html)
/// - [high level explanation of packet reception](https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/6/html/performance_tuning_guide/s-network-packet-reception)
/// - [a StackExchange question about the different send queues used by a socket](https://unix.stackexchange.com/questions/551444/what-is-the-difference-between-sock-sk-wmem-alloc-and-sock-sk-wmem-queued)
/// - other useful resources: [here](https://www.cl.cam.ac.uk/~pes20/Netsem/linuxnet.pdf)
///   and [here](https://people.cs.clemson.edu/~westall/853/notes/skbuff.pdf)
/// - [explanation of the socket backlog queue](https://medium.com/@c0ngwang/the-design-of-lock-sock-in-linux-kernel-69c3406e504b)
///
/// # Linux networking in a nutshell
///
/// The network stack uses multiple queues, both for sending an
/// receiving data. Let's start with the simplest case: packet
/// receptions.
///
/// When data is received, it is first handled by the device driver
/// and put in the device driver queue. The kernel then move the
/// packet to the socket receive queue (also called _receive
/// buffer_). Finally, this application reads it (with `recv`, `read`
/// or `recvfrom`) and the packet is dequeued.
///
/// Sending packet it slightly more complicated and the exact workflow
/// may differ from one protocol to the other so we'll just give a
/// high level overview. When an application sends data, a packet is
/// created and stored in the socket send queue (also called _send
/// buffer_). It is then passed down to the QDisc (Queuing
/// Disciplines) queue. The QDisc facility enables quality of service:
/// if some data is more urgent to transmit than other, QDisc will
/// make sure it is sent in priority. Finally, the data is put on the
/// device driver queue to be sent out.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct MemInfo {
    /// Memory currently allocated for the socket's receive
    /// queue. This attribute is known as `sk_rmem_alloc` in the
    /// kernel.
    pub receive_queue: u32,
    /// Maximum amount of memory that can be allocated for the
    /// socket's receive queue. This is set by `SO_RCVBUF`. This is
    /// _not_ the amount of memory currently allocated. This attribute
    /// is known as `sk_rcvbuf` in the kernel.
    pub receive_queue_max: u32,
    /// Memory currently allocated for the socket send queue. This
    /// attribute is known as `sk_wmem_queued` in the kernel. This
    /// does does not account for data that have been passed down the
    /// network stack (i.e. to the QDisc and device driver queues),
    /// which is reported by `bottom_send_queues` (known as
    /// `sk_wmem_alloc` in the kernel).
    ///
    /// For a TCP socket, if the congestion window is small, the
    /// kernel will move the data from the socket send queue to the
    /// QDisc queues more slowly. Thus, if the process sends a lot of
    /// data, the socket send queue (which memory is tracked by
    /// `sk_wmem_queued`) will grow while `sk_wmem_alloc` will remain
    /// small.
    pub send_queue: u32,
    /// Maximum amount of memory (in bytes) that can be allocated for
    /// this socket's send queue. This is set by `SO_SNDBUF`. This is
    /// _not_ the amount of memory currently allocated. This attribute
    /// is known as `sk_sndbuf` in the kernel.
    pub send_queue_max: u32,
    /// Memory used for packets that have been passed down the network
    /// stack, i.e. that are either in the QDisc or device driver
    /// queues. This attribute is known as `sk_wmem_alloc` in the
    /// kernel. See also [`send_queue`](#structfield.send_queue).
    pub bottom_send_queues: u32,
    /// The amount of memory already allocated for this socket but
    /// currently unused. When more memory is needed either for
    /// sending or for receiving data, it will be taken from this
    /// pool. This attribute is known as `sk_forward_alloc` in the kernel.
    pub cache: u32,
    /// The amount of memory allocated for storing socket options, for
    /// instance the key for TCP MD5 signature. This attribute is
    /// known as `sk_optmem` in the kernel.
    pub options: u32,
    /// The length of the backlog queue. When the process is using the
    /// socket, the socket is locked so the kernel cannot enqueue new
    /// packets in the receive queue. To avoid blocking the bottom
    /// half of network stack waiting for the process to release the
    /// socket, the packets are enqueued in the backlog queue. Upon
    /// releasing the socket, those packets are processed and put in
    /// the regular receive queue.
    ///
    /// Older kernels omit this eighth word. A newer payload containing a
    /// `drops` word must also contain this field.
    pub backlog_queue_length: Option<u32>,
    /// The amount of packets dropped. This is the ninth word and is absent
    /// from older kernels.
    pub drops: Option<u32>,
}

impl MemInfo {
    const WORDS_WITHOUT_BACKLOG: usize = 7;
    const WORDS_WITH_BACKLOG: usize = 8;
    const WORDS_WITH_DROPS: usize = 9;

    /// Parse a seven-, eight-, or nine-word `INET_DIAG_SKMEMINFO` payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected_lengths = [
            Self::WORDS_WITHOUT_BACKLOG * size_of::<u32>(),
            Self::WORDS_WITH_BACKLOG * size_of::<u32>(),
            Self::WORDS_WITH_DROPS * size_of::<u32>(),
        ];
        if !expected_lengths.contains(&payload.len()) {
            return Err(DecodeError::from(format!(
                "invalid INET_DIAG_SKMEMINFO length {}: expected {}, {}, \
                 or {} bytes",
                payload.len(),
                expected_lengths[0],
                expected_lengths[1],
                expected_lengths[2],
            )));
        }
        let words = payload.chunks_exact(4);
        if !words.remainder().is_empty() {
            return Err(DecodeError::from(
                "INET_DIAG_SKMEMINFO is not word-aligned",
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
            receive_queue: word(0)?,
            receive_queue_max: word(1)?,
            bottom_send_queues: word(2)?,
            send_queue_max: word(3)?,
            cache: word(4)?,
            send_queue: word(5)?,
            options: word(6)?,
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
}

impl Emitable for MemInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.drops.is_some() && self.backlog_queue_length.is_none() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "SK_MEMINFO drops cannot be emitted without backlog",
            ));
        }
        append_u32(out, self.receive_queue);
        append_u32(out, self.receive_queue_max);
        append_u32(out, self.bottom_send_queues);
        append_u32(out, self.send_queue_max);
        append_u32(out, self.cache);
        append_u32(out, self.send_queue);
        append_u32(out, self.options);
        if let Some(backlog) = self.backlog_queue_length {
            append_u32(out, backlog);
        }
        if let Some(drops) = self.drops {
            append_u32(out, drops);
        }
        Ok(())
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
struct VegasInfoBuffer {
    enabled: u32,
    rtt_count: u32,
    rtt: u32,
    min_rtt: u32,
}

/// Decoded `INET_DIAG_VEGASINFO` payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagVegasInfo {
    /// Raw `tcpv_enabled` value.
    pub enabled: u32,
    /// Number of RTT samples used by Vegas.
    pub rtt_count: u32,
    /// Current smoothed RTT in microseconds.
    pub rtt: u32,
    /// Minimum observed RTT in microseconds.
    pub min_rtt: u32,
    /// Bytes beyond the known `tcpvegas_info` layout.
    pub remains: Vec<u8>,
}

impl InetDiagVegasInfo {
    /// Construct an entry with no unknown trailing bytes.
    pub fn new(enabled: u32, rtt_count: u32, rtt: u32, min_rtt: u32) -> Self {
        Self {
            enabled,
            rtt_count,
            rtt,
            min_rtt,
            remains: Vec::new(),
        }
    }

    /// Parse a `tcpvegas_info` payload, retaining unknown trailing bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) = VegasInfoBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<VegasInfoBuffer>(),
                )
            })?;
        Ok(Self {
            enabled: raw.enabled,
            rtt_count: raw.rtt_count,
            rtt: raw.rtt,
            min_rtt: raw.min_rtt,
            remains: remains.to_vec(),
        })
    }
}

impl From<&InetDiagVegasInfo> for VegasInfoBuffer {
    fn from(value: &InetDiagVegasInfo) -> Self {
        Self {
            enabled: value.enabled,
            rtt_count: value.rtt_count,
            rtt: value.rtt,
            min_rtt: value.min_rtt,
        }
    }
}

impl Emitable for InetDiagVegasInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = VegasInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
struct DctcpInfoBuffer {
    enabled: u16,
    ce_state: u16,
    alpha: u32,
    acked_bytes_ecn: u32,
    acked_bytes_total: u32,
}

/// Decoded `INET_DIAG_DCTCPINFO` payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagDctcpInfo {
    /// Raw `dctcp_enabled` value.
    pub enabled: u16,
    /// Raw `dctcp_ce_state` value.
    pub ce_state: u16,
    /// DCTCP alpha value.
    pub alpha: u32,
    /// Acknowledged bytes marked with ECN.
    pub acked_bytes_ecn: u32,
    /// Total acknowledged bytes.
    pub acked_bytes_total: u32,
    /// Bytes beyond the known `tcp_dctcp_info` layout.
    pub remains: Vec<u8>,
}

impl InetDiagDctcpInfo {
    /// Construct an entry with no unknown trailing bytes.
    pub fn new(
        enabled: u16,
        ce_state: u16,
        alpha: u32,
        acked_bytes_ecn: u32,
        acked_bytes_total: u32,
    ) -> Self {
        Self {
            enabled,
            ce_state,
            alpha,
            acked_bytes_ecn,
            acked_bytes_total,
            remains: Vec::new(),
        }
    }

    /// Parse a `tcp_dctcp_info` payload, retaining unknown trailing bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) = DctcpInfoBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<DctcpInfoBuffer>(),
                )
            })?;
        Ok(Self {
            enabled: raw.enabled,
            ce_state: raw.ce_state,
            alpha: raw.alpha,
            acked_bytes_ecn: raw.acked_bytes_ecn,
            acked_bytes_total: raw.acked_bytes_total,
            remains: remains.to_vec(),
        })
    }
}

impl From<&InetDiagDctcpInfo> for DctcpInfoBuffer {
    fn from(value: &InetDiagDctcpInfo) -> Self {
        Self {
            enabled: value.enabled,
            ce_state: value.ce_state,
            alpha: value.alpha,
            acked_bytes_ecn: value.acked_bytes_ecn,
            acked_bytes_total: value.acked_bytes_total,
        }
    }
}

impl Emitable for InetDiagDctcpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = DctcpInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
struct BbrInfoBuffer {
    bandwidth_low: u32,
    bandwidth_high: u32,
    min_rtt: u32,
    pacing_gain: u32,
    cwnd_gain: u32,
}

/// Decoded `INET_DIAG_BBRINFO` payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagBbrInfo {
    /// Maximum-filtered bandwidth estimate in bytes per second.
    pub bandwidth: u64,
    /// Minimum filtered RTT in microseconds.
    pub min_rtt: u32,
    /// Pacing gain shifted left by eight bits.
    pub pacing_gain: u32,
    /// Congestion-window gain shifted left by eight bits.
    pub cwnd_gain: u32,
    /// Bytes beyond the known `tcp_bbr_info` layout.
    pub remains: Vec<u8>,
}

impl InetDiagBbrInfo {
    /// Construct an entry with no unknown trailing bytes.
    pub fn new(
        bandwidth: u64,
        min_rtt: u32,
        pacing_gain: u32,
        cwnd_gain: u32,
    ) -> Self {
        Self {
            bandwidth,
            min_rtt,
            pacing_gain,
            cwnd_gain,
            remains: Vec::new(),
        }
    }

    /// Parse a `tcp_bbr_info` payload, retaining unknown trailing bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) =
            BbrInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<BbrInfoBuffer>(),
                )
            })?;
        Ok(Self {
            bandwidth: u64::from(raw.bandwidth_low)
                | (u64::from(raw.bandwidth_high) << 32),
            min_rtt: raw.min_rtt,
            pacing_gain: raw.pacing_gain,
            cwnd_gain: raw.cwnd_gain,
            remains: remains.to_vec(),
        })
    }
}

impl From<&InetDiagBbrInfo> for BbrInfoBuffer {
    fn from(value: &InetDiagBbrInfo) -> Self {
        Self {
            bandwidth_low: value.bandwidth as u32,
            bandwidth_high: (value.bandwidth >> 32) as u32,
            min_rtt: value.min_rtt,
            pacing_gain: value.pacing_gain,
            cwnd_gain: value.cwnd_gain,
        }
    }
}

impl Emitable for InetDiagBbrInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = BbrInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}

/// One `sockaddr_storage` value from `INET_DIAG_LOCALS` or
/// `INET_DIAG_PEERS`.
///
/// The full 128-byte wire value is retained so unknown families, IPv6 flow
/// and scope fields, and padding round-trip unchanged.
#[derive(Debug, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub struct InetDiagSocketAddress {
    bytes: [u8; INET_DIAG_SOCKADDR_STORAGE_LEN],
}

impl InetDiagSocketAddress {
    /// Construct from an exact `sockaddr_storage` value.
    pub fn new(bytes: [u8; INET_DIAG_SOCKADDR_STORAGE_LEN]) -> Self {
        Self { bytes }
    }

    /// Construct a `sockaddr_storage` from a Rust socket address.
    pub fn from_socket_addr(address: SocketAddr) -> Self {
        let mut bytes = [0u8; INET_DIAG_SOCKADDR_STORAGE_LEN];
        match address {
            SocketAddr::V4(address) => {
                bytes[..2]
                    .copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&address.ip().octets());
            }
            SocketAddr::V6(address) => {
                bytes[..2]
                    .copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
                bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&address.flowinfo().to_be_bytes());
                bytes[8..24].copy_from_slice(&address.ip().octets());
                bytes[24..28]
                    .copy_from_slice(&address.scope_id().to_ne_bytes());
            }
        }
        Self { bytes }
    }

    /// Return the exact 128-byte `sockaddr_storage` value.
    pub fn as_bytes(&self) -> &[u8; INET_DIAG_SOCKADDR_STORAGE_LEN] {
        &self.bytes
    }

    /// Consume the value and return its exact wire bytes.
    pub fn into_bytes(self) -> [u8; INET_DIAG_SOCKADDR_STORAGE_LEN] {
        self.bytes
    }

    /// Return the address family encoded in `sa_family`.
    pub fn family(&self) -> AddressFamily {
        AddressFamily::from(
            u16::from_ne_bytes([self.bytes[0], self.bytes[1]]) as u8
        )
    }

    /// Return the IPv4 or IPv6 port in host byte order.
    pub fn port(&self) -> Option<u16> {
        match self.family() {
            AddressFamily::Inet | AddressFamily::Inet6 => {
                Some(u16::from_be_bytes([self.bytes[2], self.bytes[3]]))
            }
            _ => None,
        }
    }

    /// Return the IPv4 or IPv6 address when the family is recognized.
    pub fn ip_address(&self) -> Option<IpAddr> {
        match self.family() {
            AddressFamily::Inet => Some(IpAddr::V4(Ipv4Addr::new(
                self.bytes[4],
                self.bytes[5],
                self.bytes[6],
                self.bytes[7],
            ))),
            AddressFamily::Inet6 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&self.bytes[8..24]);
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        }
    }
}

impl Default for InetDiagSocketAddress {
    fn default() -> Self {
        Self {
            bytes: [0; INET_DIAG_SOCKADDR_STORAGE_LEN],
        }
    }
}

/// Sequence of `sockaddr_storage` entries in `INET_DIAG_LOCALS` or
/// `INET_DIAG_PEERS`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagAddressList {
    /// Complete 128-byte socket addresses in wire order.
    pub addresses: Vec<InetDiagSocketAddress>,
    /// A partial address or unknown trailing bytes.
    pub remains: Vec<u8>,
}

impl InetDiagAddressList {
    /// Construct a list with no trailing bytes.
    pub fn new(addresses: Vec<InetDiagSocketAddress>) -> Self {
        Self {
            addresses,
            remains: Vec::new(),
        }
    }

    /// Parse a sequence of `sockaddr_storage` values.
    ///
    /// Any incomplete trailing value is retained in [`Self::remains`].
    pub fn parse(payload: &[u8]) -> Self {
        let complete_len = payload.len() / INET_DIAG_SOCKADDR_STORAGE_LEN
            * INET_DIAG_SOCKADDR_STORAGE_LEN;
        let (complete, remains) = payload.split_at(complete_len);
        let addresses = complete
            .chunks_exact(INET_DIAG_SOCKADDR_STORAGE_LEN)
            .map(|chunk| {
                let mut bytes = [0u8; INET_DIAG_SOCKADDR_STORAGE_LEN];
                bytes.copy_from_slice(chunk);
                InetDiagSocketAddress::new(bytes)
            })
            .collect();
        Self {
            addresses,
            remains: remains.to_vec(),
        }
    }
}

impl Emitable for InetDiagAddressList {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for address in &self.addresses {
            append_bytes(out, address.as_bytes());
        }
        append_bytes(out, &self.remains);
        Ok(())
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
struct Md5SigBuffer {
    family: u8,
    prefix_length: u8,
    key_length: u16,
    address: [u8; 16],
    key: [u8; TCP_MD5SIG_MAXKEYLEN],
}

/// One `struct tcp_diag_md5sig` entry in `INET_DIAG_MD5SIG`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagMd5Sig {
    family: AddressFamily,
    prefix_length: u8,
    key_length: u16,
    address: [u8; 16],
    key: [u8; TCP_MD5SIG_MAXKEYLEN],
}

impl InetDiagMd5Sig {
    /// Construct an MD5 signature entry from its wire fields.
    ///
    /// The key may contain at most
    /// `TCP_MD5SIG_MAXKEYLEN` (80) bytes.
    pub fn new(
        family: AddressFamily,
        prefix_length: u8,
        address: [u8; 16],
        key: &[u8],
    ) -> Result<Self, EncodeError> {
        if key.len() > TCP_MD5SIG_MAXKEYLEN {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "TCP MD5 key length {} exceeds maximum {}",
                    key.len(),
                    TCP_MD5SIG_MAXKEYLEN
                ),
            ));
        }
        let mut key_bytes = [0u8; TCP_MD5SIG_MAXKEYLEN];
        key_bytes[..key.len()].copy_from_slice(key);
        Ok(Self {
            family,
            prefix_length,
            key_length: key.len() as u16,
            address,
            key: key_bytes,
        })
    }

    /// Parse one exact `tcp_diag_md5sig` entry.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) =
            Md5SigBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<Md5SigBuffer>(),
                )
            })?;
        if !remains.is_empty() {
            return Err(DecodeError::from(format!(
                "invalid INET_DIAG_MD5SIG entry length {}: expected {}",
                payload.len(),
                size_of::<Md5SigBuffer>()
            )));
        }
        let key_length = raw.key_length;
        if usize::from(key_length) > TCP_MD5SIG_MAXKEYLEN {
            return Err(DecodeError::from(format!(
                "TCP MD5 key length {} exceeds maximum {}",
                key_length, TCP_MD5SIG_MAXKEYLEN
            )));
        }
        Ok(Self {
            family: AddressFamily::from(raw.family),
            prefix_length: raw.prefix_length,
            key_length,
            address: raw.address,
            key: raw.key,
        })
    }

    /// Return the address family matched by this key.
    pub fn family(&self) -> AddressFamily {
        self.family
    }

    /// Return the address prefix length.
    pub fn prefix_length(&self) -> u8 {
        self.prefix_length
    }

    /// Return the encoded key length.
    pub fn key_length(&self) -> u16 {
        self.key_length
    }

    /// Return the 16-byte network-order address field.
    pub fn address(&self) -> [u8; 16] {
        self.address
    }

    /// Return the IPv4 or IPv6 address when the family is recognized.
    pub fn ip_address(&self) -> Option<IpAddr> {
        match self.family {
            AddressFamily::Inet => Some(IpAddr::V4(Ipv4Addr::new(
                self.address[0],
                self.address[1],
                self.address[2],
                self.address[3],
            ))),
            AddressFamily::Inet6 => {
                Some(IpAddr::V6(Ipv6Addr::from(self.address)))
            }
            _ => None,
        }
    }

    /// Return the active key bytes.
    pub fn key(&self) -> &[u8] {
        &self.key[..usize::from(self.key_length)]
    }

    /// Return the full fixed-size key buffer.
    pub fn key_bytes(&self) -> &[u8; TCP_MD5SIG_MAXKEYLEN] {
        &self.key
    }
}

impl From<&InetDiagMd5Sig> for Md5SigBuffer {
    fn from(value: &InetDiagMd5Sig) -> Self {
        Self {
            family: u8::from(value.family),
            prefix_length: value.prefix_length,
            key_length: value.key_length,
            address: value.address,
            key: value.key,
        }
    }
}

impl Emitable for InetDiagMd5Sig {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = Md5SigBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// Sequence of TCP MD5 signature entries in `INET_DIAG_MD5SIG`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagMd5Signatures {
    /// Complete fixed-size signature entries in wire order.
    pub entries: Vec<InetDiagMd5Sig>,
    /// A partial entry or unknown trailing bytes.
    pub remains: Vec<u8>,
}

impl InetDiagMd5Signatures {
    /// Construct a signature list with no trailing bytes.
    pub fn new(entries: Vec<InetDiagMd5Sig>) -> Self {
        Self {
            entries,
            remains: Vec::new(),
        }
    }

    /// Parse complete `tcp_diag_md5sig` entries, retaining a trailing
    /// partial value in [`Self::remains`].
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let entry_len = size_of::<Md5SigBuffer>();
        let complete_len = payload.len() / entry_len * entry_len;
        let (complete, remains) = payload.split_at(complete_len);
        let mut entries = Vec::with_capacity(complete_len / entry_len);
        for chunk in complete.chunks_exact(entry_len) {
            entries.push(
                InetDiagMd5Sig::parse(chunk)
                    .context("invalid INET_DIAG_MD5SIG entry")?,
            );
        }
        Ok(Self {
            entries,
            remains: remains.to_vec(),
        })
    }
}

impl Emitable for InetDiagMd5Signatures {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for entry in &self.entries {
            append_bytes(out, Md5SigBuffer::from(entry).as_bytes());
        }
        append_bytes(out, &self.remains);
        Ok(())
    }
}

bitflags! {
    /// First byte of `struct inet_diag_sockopt`.
    ///
    /// The UAPI declares these fields as C bitfields in declaration order.
    /// Their bit positions therefore follow the target ABI, and unknown bits
    /// are retained when parsing.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct InetDiagSocketOptionFlags: u8 {
        /// Receive errors are enabled.
        const RECV_ERR = 1 << if cfg!(target_endian = "big") { 7 } else { 0 };
        /// The socket is an inet connection socket.
        const IS_ICSK = 1 << if cfg!(target_endian = "big") { 6 } else { 1 };
        /// Freebind is enabled.
        const FREE_BIND = 1 << if cfg!(target_endian = "big") { 5 } else { 2 };
        /// IP header inclusion is enabled.
        const HDR_INCL = 1 << if cfg!(target_endian = "big") { 4 } else { 3 };
        /// Multicast loopback is enabled.
        const MC_LOOP = 1 << if cfg!(target_endian = "big") { 3 } else { 4 };
        /// Transparent socket mode is enabled.
        const TRANSPARENT = 1 << if cfg!(target_endian = "big") { 2 } else { 5 };
        /// Multicast packets are received from all interfaces.
        const MC_ALL = 1 << if cfg!(target_endian = "big") { 1 } else { 6 };
        /// Fragmentation is disabled.
        const NODE_FRAG = 1 << if cfg!(target_endian = "big") { 0 } else { 7 };
    }
}

bitflags! {
    /// Second byte of `struct inet_diag_sockopt`.
    ///
    /// Like the first byte, these are target-ABI bitfields and unused bits
    /// are preserved when parsing.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct InetDiagSocketExtendedOptionFlags: u8 {
        /// Binding may choose a port later.
        const BIND_ADDRESS_NO_PORT =
            1 << if cfg!(target_endian = "big") { 7 } else { 0 };
        /// RFC 4884 ICMP extensions are reported.
        const RECV_ERR_RFC4884 =
            1 << if cfg!(target_endian = "big") { 6 } else { 1 };
        /// Connect is deferred to the first write.
        const DEFER_CONNECT =
            1 << if cfg!(target_endian = "big") { 5 } else { 2 };
    }
}

/// Decoded `INET_DIAG_SOCKOPT` payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagSocketOptions {
    /// First packed option byte.
    pub flags: InetDiagSocketOptionFlags,
    /// Second packed option byte.
    pub extended_flags: InetDiagSocketExtendedOptionFlags,
    /// Bytes beyond the two-byte UAPI structure.
    pub remains: Vec<u8>,
}

impl InetDiagSocketOptions {
    /// Construct options with no unknown trailing bytes.
    pub fn new(
        flags: InetDiagSocketOptionFlags,
        extended_flags: InetDiagSocketExtendedOptionFlags,
    ) -> Self {
        Self {
            flags,
            extended_flags,
            remains: Vec::new(),
        }
    }

    /// Parse an `INET_DIAG_SOCKOPT` payload.
    ///
    /// The UAPI layout is two bytes. Any trailing bytes are retained in
    /// [`InetDiagSocketOptions::remains`].
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let Some((flags, rest)) = payload.split_first() else {
            return Err(DecodeError::buffer_too_small(0, 2));
        };
        let Some((extended_flags, remains)) = rest.split_first() else {
            return Err(DecodeError::buffer_too_small(1, 2));
        };
        Ok(Self {
            flags: InetDiagSocketOptionFlags::from_bits_retain(*flags),
            extended_flags: InetDiagSocketExtendedOptionFlags::from_bits_retain(
                *extended_flags,
            ),
            remains: remains.to_vec(),
        })
    }
}

impl Emitable for InetDiagSocketOptions {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.push(self.flags.bits());
        out.push(self.extended_flags.bits());
        append_bytes(out, &self.remains);
        Ok(())
    }
}

/// Raw value of the `INET_DIAG_SKV6ONLY` attribute.
///
/// Linux emits a byte that is zero when the socket accepts IPv4-mapped IPv6
/// connections and nonzero when `IPV6_V6ONLY` is enabled. Keeping the raw
/// byte preserves any unknown value emitted by a future kernel.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct InetDiagSkV6Only(u8);

impl InetDiagSkV6Only {
    /// The socket accepts IPv4-mapped IPv6 connections.
    pub const DISABLED: Self = Self(0);

    /// The socket is restricted to IPv6.
    pub const ENABLED: Self = Self(1);

    /// Construct from the exact wire byte.
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Return the exact wire byte.
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Return whether the socket is configured as IPv6-only.
    pub const fn is_v6_only(self) -> bool {
        self.0 != 0
    }
}

impl From<bool> for InetDiagSkV6Only {
    fn from(enabled: bool) -> Self {
        if enabled {
            Self::ENABLED
        } else {
            Self::DISABLED
        }
    }
}

impl From<u8> for InetDiagSkV6Only {
    fn from(raw: u8) -> Self {
        Self::new(raw)
    }
}

impl From<InetDiagSkV6Only> for u8 {
    fn from(value: InetDiagSkV6Only) -> Self {
        value.as_u8()
    }
}

/// TLS protocol version reported by `TLS_INFO_VERSION`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum InetTlsVersion {
    /// `TLS_1_2_VERSION` (`0x0303`).
    Tls12,
    /// `TLS_1_3_VERSION` (`0x0304`).
    Tls13,
    /// A version value not known to this crate.
    Other(u16),
}

impl InetTlsVersion {
    /// Convert a wire value while preserving unknown versions.
    pub const fn from_u16(raw: u16) -> Self {
        match raw {
            TLS_VERSION_1_2 => Self::Tls12,
            TLS_VERSION_1_3 => Self::Tls13,
            value => Self::Other(value),
        }
    }

    /// Return the exact wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Tls12 => TLS_VERSION_1_2,
            Self::Tls13 => TLS_VERSION_1_3,
            Self::Other(value) => value,
        }
    }
}

impl From<u16> for InetTlsVersion {
    fn from(raw: u16) -> Self {
        Self::from_u16(raw)
    }
}

impl From<InetTlsVersion> for u16 {
    fn from(version: InetTlsVersion) -> Self {
        version.as_u16()
    }
}

/// TLS cipher reported by `TLS_INFO_CIPHER`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum InetTlsCipher {
    /// `TLS_CIPHER_AES_GCM_128`.
    AesGcm128,
    /// `TLS_CIPHER_AES_GCM_256`.
    AesGcm256,
    /// `TLS_CIPHER_AES_CCM_128`.
    AesCcm128,
    /// `TLS_CIPHER_CHACHA20_POLY1305`.
    ChaCha20Poly1305,
    /// `TLS_CIPHER_SM4_GCM`.
    Sm4Gcm,
    /// `TLS_CIPHER_SM4_CCM`.
    Sm4Ccm,
    /// `TLS_CIPHER_ARIA_GCM_128`.
    AriaGcm128,
    /// `TLS_CIPHER_ARIA_GCM_256`.
    AriaGcm256,
    /// A cipher value not known to this crate.
    Other(u16),
}

impl InetTlsCipher {
    /// Convert a wire value while preserving unknown ciphers.
    pub const fn from_u16(raw: u16) -> Self {
        match raw {
            TLS_CIPHER_AES_GCM_128 => Self::AesGcm128,
            TLS_CIPHER_AES_GCM_256 => Self::AesGcm256,
            TLS_CIPHER_AES_CCM_128 => Self::AesCcm128,
            TLS_CIPHER_CHACHA20_POLY1305 => Self::ChaCha20Poly1305,
            TLS_CIPHER_SM4_GCM => Self::Sm4Gcm,
            TLS_CIPHER_SM4_CCM => Self::Sm4Ccm,
            TLS_CIPHER_ARIA_GCM_128 => Self::AriaGcm128,
            TLS_CIPHER_ARIA_GCM_256 => Self::AriaGcm256,
            value => Self::Other(value),
        }
    }

    /// Return the exact wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::AesGcm128 => TLS_CIPHER_AES_GCM_128,
            Self::AesGcm256 => TLS_CIPHER_AES_GCM_256,
            Self::AesCcm128 => TLS_CIPHER_AES_CCM_128,
            Self::ChaCha20Poly1305 => TLS_CIPHER_CHACHA20_POLY1305,
            Self::Sm4Gcm => TLS_CIPHER_SM4_GCM,
            Self::Sm4Ccm => TLS_CIPHER_SM4_CCM,
            Self::AriaGcm128 => TLS_CIPHER_ARIA_GCM_128,
            Self::AriaGcm256 => TLS_CIPHER_ARIA_GCM_256,
            Self::Other(value) => value,
        }
    }
}

impl From<u16> for InetTlsCipher {
    fn from(raw: u16) -> Self {
        Self::from_u16(raw)
    }
}

impl From<InetTlsCipher> for u16 {
    fn from(cipher: InetTlsCipher) -> Self {
        cipher.as_u16()
    }
}

/// Directional TLS offload configuration reported by `TLS_INFO_TXCONF` or
/// `TLS_INFO_RXCONF`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum InetTlsConfig {
    /// TLS is not configured in this direction.
    #[default]
    Unconfigured,
    /// `TLS_CONF_BASE`.
    Base,
    /// `TLS_CONF_SW`.
    Software,
    /// `TLS_CONF_HW`.
    Hardware,
    /// `TLS_CONF_HW_RECORD`.
    HardwareRecord,
    /// A configuration value not known to this crate.
    Other(u16),
}

impl InetTlsConfig {
    /// Convert a wire value while preserving unknown configurations.
    pub const fn from_u16(raw: u16) -> Self {
        match raw {
            0 => Self::Unconfigured,
            TLS_CONF_BASE => Self::Base,
            TLS_CONF_SW => Self::Software,
            TLS_CONF_HW => Self::Hardware,
            TLS_CONF_HW_RECORD => Self::HardwareRecord,
            value => Self::Other(value),
        }
    }

    /// Return the exact wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Unconfigured => 0,
            Self::Base => TLS_CONF_BASE,
            Self::Software => TLS_CONF_SW,
            Self::Hardware => TLS_CONF_HW,
            Self::HardwareRecord => TLS_CONF_HW_RECORD,
            Self::Other(value) => value,
        }
    }
}

impl From<u16> for InetTlsConfig {
    fn from(raw: u16) -> Self {
        Self::from_u16(raw)
    }
}

impl From<InetTlsConfig> for u16 {
    fn from(config: InetTlsConfig) -> Self {
        config.as_u16()
    }
}

/// Decoded value of one nested `INET_ULP_INFO_TLS` attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetUlpTlsAttributeValue {
    /// `TLS_INFO_UNSPEC` opaque payload.
    Unspec(Vec<u8>),
    /// `TLS_INFO_VERSION`.
    Version(InetTlsVersion),
    /// `TLS_INFO_CIPHER`.
    Cipher(InetTlsCipher),
    /// `TLS_INFO_TXCONF`.
    TxConfig(InetTlsConfig),
    /// `TLS_INFO_RXCONF`.
    RxConfig(InetTlsConfig),
    /// `TLS_INFO_ZC_RO_TX` flag, retaining any payload bytes.
    ZeroCopyReadOnlyTx(Vec<u8>),
    /// `TLS_INFO_RX_NO_PAD` flag, retaining any payload bytes.
    RxNoPad(Vec<u8>),
    /// `TLS_INFO_TX_MAX_PAYLOAD_LEN`.
    TxMaxPayloadLength(u16),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for InetUlpTlsAttributeValue {
    fn default() -> Self {
        Self::Unspec(Vec::new())
    }
}

/// One nested attribute inside `INET_ULP_INFO_TLS`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetUlpTlsAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// Decoded TLS information value.
    pub value: InetUlpTlsAttributeValue,
}

impl InetUlpTlsAttribute {
    /// Construct a TLS attribute with no NLA flags.
    pub const fn new(value: InetUlpTlsAttributeValue) -> Self {
        Self {
            flags: NlaFlags::empty(),
            value,
        }
    }

    /// Set NLA flags.
    pub const fn with_flags(mut self, flags: NlaFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl Default for InetUlpTlsAttribute {
    fn default() -> Self {
        Self::new(InetUlpTlsAttributeValue::default())
    }
}

impl Nla for InetUlpTlsAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.value {
            InetUlpTlsAttributeValue::Unspec(bytes)
            | InetUlpTlsAttributeValue::ZeroCopyReadOnlyTx(bytes)
            | InetUlpTlsAttributeValue::RxNoPad(bytes) => {
                append_bytes(out, bytes);
                Ok(())
            }
            InetUlpTlsAttributeValue::Version(version) => {
                append_u16(out, version.as_u16());
                Ok(())
            }
            InetUlpTlsAttributeValue::Cipher(cipher) => {
                append_u16(out, cipher.as_u16());
                Ok(())
            }
            InetUlpTlsAttributeValue::TxConfig(config)
            | InetUlpTlsAttributeValue::RxConfig(config) => {
                append_u16(out, config.as_u16());
                Ok(())
            }
            InetUlpTlsAttributeValue::TxMaxPayloadLength(length) => {
                append_u16(out, *length);
                Ok(())
            }
            InetUlpTlsAttributeValue::Other(attribute) => {
                attribute.emit_value(out)
            }
        }
    }

    fn kind(&self) -> u16 {
        let kind = match &self.value {
            InetUlpTlsAttributeValue::Unspec(_) => INET_ULP_TLS_UNSPEC,
            InetUlpTlsAttributeValue::Version(_) => INET_ULP_TLS_VERSION,
            InetUlpTlsAttributeValue::Cipher(_) => INET_ULP_TLS_CIPHER,
            InetUlpTlsAttributeValue::TxConfig(_) => INET_ULP_TLS_TXCONF,
            InetUlpTlsAttributeValue::RxConfig(_) => INET_ULP_TLS_RXCONF,
            InetUlpTlsAttributeValue::ZeroCopyReadOnlyTx(_) => {
                INET_ULP_TLS_ZC_RO_TX
            }
            InetUlpTlsAttributeValue::RxNoPad(_) => INET_ULP_TLS_RX_NO_PAD,
            InetUlpTlsAttributeValue::TxMaxPayloadLength(_) => {
                INET_ULP_TLS_TX_MAX_PAYLOAD_LEN
            }
            InetUlpTlsAttributeValue::Other(attribute) => attribute.kind(),
        };
        kind | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetUlpTlsAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let payload = buf.value();
        let value = match buf.kind_bare() {
            INET_ULP_TLS_UNSPEC => {
                InetUlpTlsAttributeValue::Unspec(payload.to_vec())
            }
            INET_ULP_TLS_VERSION => {
                InetUlpTlsAttributeValue::Version(InetTlsVersion::from_u16(
                    parse_u16(payload)
                        .context("invalid TLS_INFO_VERSION value")?,
                ))
            }
            INET_ULP_TLS_CIPHER => {
                InetUlpTlsAttributeValue::Cipher(InetTlsCipher::from_u16(
                    parse_u16(payload)
                        .context("invalid TLS_INFO_CIPHER value")?,
                ))
            }
            INET_ULP_TLS_TXCONF => {
                InetUlpTlsAttributeValue::TxConfig(InetTlsConfig::from_u16(
                    parse_u16(payload)
                        .context("invalid TLS_INFO_TXCONF value")?,
                ))
            }
            INET_ULP_TLS_RXCONF => {
                InetUlpTlsAttributeValue::RxConfig(InetTlsConfig::from_u16(
                    parse_u16(payload)
                        .context("invalid TLS_INFO_RXCONF value")?,
                ))
            }
            INET_ULP_TLS_ZC_RO_TX => {
                InetUlpTlsAttributeValue::ZeroCopyReadOnlyTx(payload.to_vec())
            }
            INET_ULP_TLS_RX_NO_PAD => {
                InetUlpTlsAttributeValue::RxNoPad(payload.to_vec())
            }
            INET_ULP_TLS_TX_MAX_PAYLOAD_LEN => {
                InetUlpTlsAttributeValue::TxMaxPayloadLength(
                    parse_u16(payload)
                        .context("invalid TLS_INFO_TX_MAX_PAYLOAD_LEN value")?,
                )
            }
            _ => InetUlpTlsAttributeValue::Other(DefaultNla::new(
                buf.kind_bare(),
                payload.to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

/// Decoded nested TLS information inside `INET_ULP_INFO_TLS`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetUlpTlsInfo {
    /// Nested TLS attributes in wire order.
    pub attributes: Vec<InetUlpTlsAttribute>,
}

impl InetUlpTlsInfo {
    /// Construct TLS information from nested attributes.
    pub fn new(attributes: Vec<InetUlpTlsAttribute>) -> Self {
        Self { attributes }
    }

    /// Parse an `INET_ULP_INFO_TLS` nested attribute payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut attributes = Vec::new();
        for nla in NlasIterator::new(payload)? {
            attributes.push(
                InetUlpTlsAttribute::parse(&nla)
                    .context("invalid nested TLS attribute")?,
            );
        }
        Ok(Self { attributes })
    }

    /// Return the TLS version when present.
    pub fn version(&self) -> Option<InetTlsVersion> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpTlsAttributeValue::Version(version) = attribute.value
            {
                Some(version)
            } else {
                None
            }
        })
    }

    /// Return the TLS cipher when present.
    pub fn cipher(&self) -> Option<InetTlsCipher> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpTlsAttributeValue::Cipher(cipher) = attribute.value {
                Some(cipher)
            } else {
                None
            }
        })
    }

    /// Return the transmit TLS configuration when present.
    pub fn tx_config(&self) -> Option<InetTlsConfig> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpTlsAttributeValue::TxConfig(config) = attribute.value
            {
                Some(config)
            } else {
                None
            }
        })
    }

    /// Return the receive TLS configuration when present.
    pub fn rx_config(&self) -> Option<InetTlsConfig> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpTlsAttributeValue::RxConfig(config) = attribute.value
            {
                Some(config)
            } else {
                None
            }
        })
    }

    /// Return whether `TLS_INFO_ZC_RO_TX` is present.
    pub fn has_zero_copy_read_only_tx(&self) -> bool {
        self.attributes.iter().any(|attribute| {
            matches!(
                attribute.value,
                InetUlpTlsAttributeValue::ZeroCopyReadOnlyTx(_)
            )
        })
    }

    /// Return whether `TLS_INFO_RX_NO_PAD` is present.
    pub fn has_rx_no_pad(&self) -> bool {
        self.attributes.iter().any(|attribute| {
            matches!(attribute.value, InetUlpTlsAttributeValue::RxNoPad(_))
        })
    }

    /// Return the maximum plaintext payload length when present.
    pub fn tx_max_payload_length(&self) -> Option<u16> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpTlsAttributeValue::TxMaxPayloadLength(length) =
                attribute.value
            {
                Some(length)
            } else {
                None
            }
        })
    }
}

impl Emitable for InetUlpTlsInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

bitflags! {
    /// MPTCP subflow flags reported by `MPTCP_SUBFLOW_ATTR_FLAGS`.
    ///
    /// Unknown bits are retained when parsing.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct MptcpSubflowFlags: u32 {
        /// Remote peer requested or negotiated MP_CAPABLE.
        const MP_CAPABLE_REMOTE = 1 << 0;
        /// Local endpoint requested or negotiated MP_CAPABLE.
        const MP_CAPABLE_LOCAL = 1 << 1;
        /// Remote peer requested or negotiated MP_JOIN.
        const MP_JOIN_REMOTE = 1 << 2;
        /// Local endpoint requested or negotiated MP_JOIN.
        const MP_JOIN_LOCAL = 1 << 3;
        /// Remote peer marked this subflow as backup.
        const BACKUP_REMOTE = 1 << 4;
        /// Local endpoint marked this subflow as backup.
        const BACKUP_LOCAL = 1 << 5;
        /// The subflow is fully established.
        const FULLY_ESTABLISHED = 1 << 6;
        /// The subflow is connected.
        const CONNECTED = 1 << 7;
        /// The data-sequence mapping is valid.
        const MAP_VALID = 1 << 8;
    }
}

/// Decoded value of one nested `INET_ULP_INFO_MPTCP` attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetUlpMptcpAttributeValue {
    /// `MPTCP_SUBFLOW_ATTR_UNSPEC` opaque payload.
    Unspec(Vec<u8>),
    /// Remote peer token.
    TokenRemote(u32),
    /// Local endpoint token.
    TokenLocal(u32),
    /// Relative data-sequence write value.
    RelativeWriteSequence(u32),
    /// Data-sequence mapping value.
    MapSequence(u64),
    /// Subflow-sequence mapping value.
    MapSubflowSequence(u32),
    /// Subflow sequence-number offset.
    SubflowSequenceOffset(u32),
    /// Mapped data length.
    MapDataLength(u16),
    /// MPTCP subflow flags.
    Flags(MptcpSubflowFlags),
    /// Remote endpoint ID.
    RemoteId(u8),
    /// Local endpoint ID.
    LocalId(u8),
    /// `MPTCP_SUBFLOW_ATTR_PAD` bytes.
    Padding(Vec<u8>),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for InetUlpMptcpAttributeValue {
    fn default() -> Self {
        Self::Unspec(Vec::new())
    }
}

/// One nested attribute inside `INET_ULP_INFO_MPTCP`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetUlpMptcpAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// Decoded MPTCP subflow information.
    pub value: InetUlpMptcpAttributeValue,
}

impl InetUlpMptcpAttribute {
    /// Construct an MPTCP subflow attribute with no NLA flags.
    pub const fn new(value: InetUlpMptcpAttributeValue) -> Self {
        Self {
            flags: NlaFlags::empty(),
            value,
        }
    }

    /// Set NLA flags.
    pub const fn with_flags(mut self, flags: NlaFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl Default for InetUlpMptcpAttribute {
    fn default() -> Self {
        Self::new(InetUlpMptcpAttributeValue::default())
    }
}

impl Nla for InetUlpMptcpAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.value {
            InetUlpMptcpAttributeValue::Unspec(bytes)
            | InetUlpMptcpAttributeValue::Padding(bytes) => {
                append_bytes(out, bytes);
                Ok(())
            }
            InetUlpMptcpAttributeValue::TokenRemote(token)
            | InetUlpMptcpAttributeValue::TokenLocal(token)
            | InetUlpMptcpAttributeValue::RelativeWriteSequence(token)
            | InetUlpMptcpAttributeValue::MapSubflowSequence(token)
            | InetUlpMptcpAttributeValue::SubflowSequenceOffset(token) => {
                append_u32(out, *token);
                Ok(())
            }
            InetUlpMptcpAttributeValue::MapSequence(sequence) => {
                append_u64(out, *sequence);
                Ok(())
            }
            InetUlpMptcpAttributeValue::MapDataLength(length) => {
                append_u16(out, *length);
                Ok(())
            }
            InetUlpMptcpAttributeValue::Flags(flags) => {
                append_u32(out, flags.bits());
                Ok(())
            }
            InetUlpMptcpAttributeValue::RemoteId(id)
            | InetUlpMptcpAttributeValue::LocalId(id) => {
                out.push(*id);
                Ok(())
            }
            InetUlpMptcpAttributeValue::Other(attribute) => {
                attribute.emit_value(out)
            }
        }
    }

    fn kind(&self) -> u16 {
        let kind = match &self.value {
            InetUlpMptcpAttributeValue::Unspec(_) => MPTCP_SUBFLOW_ATTR_UNSPEC,
            InetUlpMptcpAttributeValue::TokenRemote(_) => {
                MPTCP_SUBFLOW_ATTR_TOKEN_REM
            }
            InetUlpMptcpAttributeValue::TokenLocal(_) => {
                MPTCP_SUBFLOW_ATTR_TOKEN_LOC
            }
            InetUlpMptcpAttributeValue::RelativeWriteSequence(_) => {
                MPTCP_SUBFLOW_ATTR_RELWRITE_SEQ
            }
            InetUlpMptcpAttributeValue::MapSequence(_) => {
                MPTCP_SUBFLOW_ATTR_MAP_SEQ
            }
            InetUlpMptcpAttributeValue::MapSubflowSequence(_) => {
                MPTCP_SUBFLOW_ATTR_MAP_SFSEQ
            }
            InetUlpMptcpAttributeValue::SubflowSequenceOffset(_) => {
                MPTCP_SUBFLOW_ATTR_SSN_OFFSET
            }
            InetUlpMptcpAttributeValue::MapDataLength(_) => {
                MPTCP_SUBFLOW_ATTR_MAP_DATALEN
            }
            InetUlpMptcpAttributeValue::Flags(_) => MPTCP_SUBFLOW_ATTR_FLAGS,
            InetUlpMptcpAttributeValue::RemoteId(_) => {
                MPTCP_SUBFLOW_ATTR_ID_REM
            }
            InetUlpMptcpAttributeValue::LocalId(_) => MPTCP_SUBFLOW_ATTR_ID_LOC,
            InetUlpMptcpAttributeValue::Padding(_) => MPTCP_SUBFLOW_ATTR_PAD,
            InetUlpMptcpAttributeValue::Other(attribute) => attribute.kind(),
        };
        kind | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetUlpMptcpAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let payload = buf.value();
        let value = match buf.kind_bare() {
            MPTCP_SUBFLOW_ATTR_UNSPEC => {
                InetUlpMptcpAttributeValue::Unspec(payload.to_vec())
            }
            MPTCP_SUBFLOW_ATTR_TOKEN_REM => {
                InetUlpMptcpAttributeValue::TokenRemote(
                    parse_u32(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_TOKEN_REM")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_TOKEN_LOC => {
                InetUlpMptcpAttributeValue::TokenLocal(
                    parse_u32(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_TOKEN_LOC")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_RELWRITE_SEQ => {
                InetUlpMptcpAttributeValue::RelativeWriteSequence(
                    parse_u32(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_RELWRITE_SEQ")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_MAP_SEQ => {
                InetUlpMptcpAttributeValue::MapSequence(
                    parse_u64(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_MAP_SEQ")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_MAP_SFSEQ => {
                InetUlpMptcpAttributeValue::MapSubflowSequence(
                    parse_u32(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_MAP_SFSEQ")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_SSN_OFFSET => {
                InetUlpMptcpAttributeValue::SubflowSequenceOffset(
                    parse_u32(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_SSN_OFFSET")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_MAP_DATALEN => {
                InetUlpMptcpAttributeValue::MapDataLength(
                    parse_u16(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_MAP_DATALEN")?,
                )
            }
            MPTCP_SUBFLOW_ATTR_FLAGS => InetUlpMptcpAttributeValue::Flags(
                MptcpSubflowFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid MPTCP_SUBFLOW_ATTR_FLAGS")?,
                ),
            ),
            MPTCP_SUBFLOW_ATTR_ID_REM => InetUlpMptcpAttributeValue::RemoteId(
                parse_u8(payload)
                    .context("invalid MPTCP_SUBFLOW_ATTR_ID_REM")?,
            ),
            MPTCP_SUBFLOW_ATTR_ID_LOC => InetUlpMptcpAttributeValue::LocalId(
                parse_u8(payload)
                    .context("invalid MPTCP_SUBFLOW_ATTR_ID_LOC")?,
            ),
            MPTCP_SUBFLOW_ATTR_PAD => {
                InetUlpMptcpAttributeValue::Padding(payload.to_vec())
            }
            _ => InetUlpMptcpAttributeValue::Other(DefaultNla::new(
                buf.kind_bare(),
                payload.to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

/// Decoded nested MPTCP subflow information inside
/// `INET_ULP_INFO_MPTCP`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetUlpMptcpInfo {
    /// Nested MPTCP attributes in wire order.
    pub attributes: Vec<InetUlpMptcpAttribute>,
}

impl InetUlpMptcpInfo {
    /// Construct MPTCP subflow information from nested attributes.
    pub fn new(attributes: Vec<InetUlpMptcpAttribute>) -> Self {
        Self { attributes }
    }

    /// Parse an `INET_ULP_INFO_MPTCP` nested attribute payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut attributes = Vec::new();
        for nla in NlasIterator::new(payload)? {
            attributes.push(
                InetUlpMptcpAttribute::parse(&nla)
                    .context("invalid nested MPTCP attribute")?,
            );
        }
        Ok(Self { attributes })
    }

    /// Return the remote peer token when present.
    pub fn token_remote(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::TokenRemote(token) =
                attribute.value
            {
                Some(token)
            } else {
                None
            }
        })
    }

    /// Return the local endpoint token when present.
    pub fn token_local(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::TokenLocal(token) =
                attribute.value
            {
                Some(token)
            } else {
                None
            }
        })
    }

    /// Return the relative data-sequence write value when present.
    pub fn relative_write_sequence(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::RelativeWriteSequence(value) =
                attribute.value
            {
                Some(value)
            } else {
                None
            }
        })
    }

    /// Return the subflow flags when present.
    pub fn flags(&self) -> Option<MptcpSubflowFlags> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::Flags(flags) = attribute.value {
                Some(flags)
            } else {
                None
            }
        })
    }

    /// Return the data-sequence mapping value when present.
    pub fn map_sequence(&self) -> Option<u64> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::MapSequence(sequence) =
                attribute.value
            {
                Some(sequence)
            } else {
                None
            }
        })
    }

    /// Return the subflow-sequence mapping value when present.
    pub fn map_subflow_sequence(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::MapSubflowSequence(value) =
                attribute.value
            {
                Some(value)
            } else {
                None
            }
        })
    }

    /// Return the subflow sequence-number offset when present.
    pub fn subflow_sequence_offset(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::SubflowSequenceOffset(value) =
                attribute.value
            {
                Some(value)
            } else {
                None
            }
        })
    }

    /// Return the mapped data length when present.
    pub fn map_data_length(&self) -> Option<u16> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::MapDataLength(length) =
                attribute.value
            {
                Some(length)
            } else {
                None
            }
        })
    }

    /// Return the remote endpoint ID when present.
    pub fn remote_id(&self) -> Option<u8> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::RemoteId(id) = attribute.value {
                Some(id)
            } else {
                None
            }
        })
    }

    /// Return the local endpoint ID when present.
    pub fn local_id(&self) -> Option<u8> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpMptcpAttributeValue::LocalId(id) = attribute.value {
                Some(id)
            } else {
                None
            }
        })
    }
}

impl Emitable for InetUlpMptcpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

/// Decoded `INET_DIAG_ULP_INFO` nested payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetUlpInfo {
    /// Nested ULP attributes in wire order.
    pub attributes: Vec<InetUlpInfoAttribute>,
}

impl InetUlpInfo {
    /// Construct from nested ULP attributes.
    pub fn new(attributes: Vec<InetUlpInfoAttribute>) -> Self {
        Self { attributes }
    }

    /// Return the upper-layer protocol name when present.
    pub fn name(&self) -> Option<&str> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpInfoAttributeValue::Name(name) = &attribute.value {
                Some(name.as_str())
            } else {
                None
            }
        })
    }

    /// Return decoded TLS information when present.
    pub fn tls(&self) -> Option<&InetUlpTlsInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpInfoAttributeValue::Tls(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded MPTCP subflow information when present.
    pub fn mptcp(&self) -> Option<&InetUlpMptcpInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetUlpInfoAttributeValue::Mptcp(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }
}

impl Emitable for InetUlpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

/// One nested attribute inside `INET_DIAG_ULP_INFO`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetUlpInfoAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// Decoded ULP information value.
    pub value: InetUlpInfoAttributeValue,
}

impl InetUlpInfoAttribute {
    /// Construct a nested ULP attribute with no NLA flags.
    pub const fn new(value: InetUlpInfoAttributeValue) -> Self {
        Self {
            flags: NlaFlags::empty(),
            value,
        }
    }

    /// Set NLA flags.
    pub const fn with_flags(mut self, flags: NlaFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl Default for InetUlpInfoAttribute {
    fn default() -> Self {
        Self::new(InetUlpInfoAttributeValue::default())
    }
}

/// Decoded value of a nested ULP information attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetUlpInfoAttributeValue {
    /// `INET_ULP_INFO_UNSPEC` opaque payload.
    Unspec(Vec<u8>),
    /// `INET_ULP_INFO_NAME` NUL-terminated protocol name.
    Name(String),
    /// `INET_ULP_INFO_TLS` nested TLS attributes.
    Tls(InetUlpTlsInfo),
    /// `INET_ULP_INFO_MPTCP` nested MPTCP attributes.
    Mptcp(InetUlpMptcpInfo),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for InetUlpInfoAttributeValue {
    fn default() -> Self {
        Self::Unspec(Vec::new())
    }
}

impl Nla for InetUlpInfoAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.value {
            InetUlpInfoAttributeValue::Unspec(bytes) => {
                append_bytes(out, bytes);
                Ok(())
            }
            InetUlpInfoAttributeValue::Name(name) => {
                validate_utf8_c_string(
                    name,
                    TCP_ULP_NAME_MAX_WITH_NUL,
                    "INET_ULP_INFO_NAME",
                )?;
                append_bytes(out, name.as_bytes());
                out.push(0);
                Ok(())
            }
            InetUlpInfoAttributeValue::Tls(info) => info.emit_nested(out),
            InetUlpInfoAttributeValue::Mptcp(info) => info.emit_nested(out),
            InetUlpInfoAttributeValue::Other(attribute) => {
                attribute.emit_value(out)
            }
        }
    }

    fn kind(&self) -> u16 {
        let kind = match &self.value {
            InetUlpInfoAttributeValue::Unspec(_) => INET_ULP_INFO_UNSPEC,
            InetUlpInfoAttributeValue::Name(_) => INET_ULP_INFO_NAME,
            InetUlpInfoAttributeValue::Tls(_) => INET_ULP_INFO_TLS,
            InetUlpInfoAttributeValue::Mptcp(_) => INET_ULP_INFO_MPTCP,
            InetUlpInfoAttributeValue::Other(attribute) => attribute.kind(),
        };
        kind | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetUlpInfoAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let payload = buf.value();
        let value = match buf.kind_bare() {
            INET_ULP_INFO_UNSPEC => {
                InetUlpInfoAttributeValue::Unspec(payload.to_vec())
            }
            INET_ULP_INFO_NAME => {
                InetUlpInfoAttributeValue::Name(parse_utf8_c_string(
                    payload,
                    TCP_ULP_NAME_MAX_WITH_NUL,
                    "INET_ULP_INFO_NAME",
                )?)
            }
            INET_ULP_INFO_TLS => InetUlpInfoAttributeValue::Tls(
                InetUlpTlsInfo::parse(payload)
                    .context("invalid INET_ULP_INFO_TLS value")?,
            ),
            INET_ULP_INFO_MPTCP => InetUlpInfoAttributeValue::Mptcp(
                InetUlpMptcpInfo::parse(payload)
                    .context("invalid INET_ULP_INFO_MPTCP value")?,
            ),
            _ => InetUlpInfoAttributeValue::Other(DefaultNla::new(
                buf.kind_bare(),
                payload.to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

fn parse_ulp_info(payload: &[u8]) -> Result<InetUlpInfo, DecodeError> {
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(payload)? {
        attributes.push(
            InetUlpInfoAttribute::parse(&nla)
                .context("invalid nested ULP attribute")?,
        );
    }
    Ok(InetUlpInfo { attributes })
}

/// A raw byte value stored in a socket BPF storage map.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetSkBpfStorageValue {
    bytes: Vec<u8>,
}

impl InetSkBpfStorageValue {
    /// Construct from exact map value bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Return the exact map value bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Emitable for InetSkBpfStorageValue {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.bytes);
        Ok(())
    }
}

/// One socket-local BPF storage entry.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagSkBpfStorage {
    /// Nested map attributes in wire order.
    pub attributes: Vec<InetDiagSkBpfStorageAttribute>,
}

impl InetDiagSkBpfStorage {
    /// Construct a storage entry from its nested attributes.
    pub fn new(attributes: Vec<InetDiagSkBpfStorageAttribute>) -> Self {
        Self { attributes }
    }

    /// Return the BPF map ID when present.
    pub fn map_id(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagSkBpfStorageAttributeValue::MapId(map_id) =
                &attribute.value
            {
                Some(*map_id)
            } else {
                None
            }
        })
    }

    /// Return the BPF map value when present.
    pub fn map_value(&self) -> Option<&InetSkBpfStorageValue> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagSkBpfStorageAttributeValue::MapValue(value) =
                &attribute.value
            {
                Some(value)
            } else {
                None
            }
        })
    }
}

impl Emitable for InetDiagSkBpfStorage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

/// One attribute inside a socket BPF storage entry.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagSkBpfStorageAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// Decoded storage attribute value.
    pub value: InetDiagSkBpfStorageAttributeValue,
}

impl InetDiagSkBpfStorageAttribute {
    /// Construct an attribute with no NLA flags.
    pub const fn new(value: InetDiagSkBpfStorageAttributeValue) -> Self {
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

impl Default for InetDiagSkBpfStorageAttribute {
    fn default() -> Self {
        Self::new(InetDiagSkBpfStorageAttributeValue::default())
    }
}

impl From<InetDiagSkBpfStorageAttributeValue>
    for InetDiagSkBpfStorageAttribute
{
    fn from(value: InetDiagSkBpfStorageAttributeValue) -> Self {
        Self::new(value)
    }
}

/// Value of one attribute inside a socket BPF storage entry.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetDiagSkBpfStorageAttributeValue {
    /// Eight-byte alignment padding.
    Padding(Vec<u8>),
    /// BPF map ID.
    MapId(u32),
    /// BPF map value.
    MapValue(InetSkBpfStorageValue),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for InetDiagSkBpfStorageAttributeValue {
    fn default() -> Self {
        Self::Padding(Vec::new())
    }
}

impl Nla for InetDiagSkBpfStorageAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.value {
            InetDiagSkBpfStorageAttributeValue::Padding(bytes) => {
                append_bytes(out, bytes);
                Ok(())
            }
            InetDiagSkBpfStorageAttributeValue::MapId(map_id) => {
                append_u32(out, *map_id);
                Ok(())
            }
            InetDiagSkBpfStorageAttributeValue::MapValue(value) => {
                value.emit_nested(out)
            }
            InetDiagSkBpfStorageAttributeValue::Other(attribute) => {
                attribute.emit_value(out)
            }
        }
    }

    fn kind(&self) -> u16 {
        let kind = match &self.value {
            InetDiagSkBpfStorageAttributeValue::Padding(_) => {
                SK_DIAG_BPF_STORAGE_PAD
            }
            InetDiagSkBpfStorageAttributeValue::MapId(_) => {
                SK_DIAG_BPF_STORAGE_MAP_ID
            }
            InetDiagSkBpfStorageAttributeValue::MapValue(_) => {
                SK_DIAG_BPF_STORAGE_MAP_VALUE
            }
            InetDiagSkBpfStorageAttributeValue::Other(attribute) => {
                attribute.kind()
            }
        };
        kind | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagSkBpfStorageAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let payload = buf.value();
        let value = match buf.kind_bare() {
            SK_DIAG_BPF_STORAGE_PAD => {
                InetDiagSkBpfStorageAttributeValue::Padding(payload.to_vec())
            }
            SK_DIAG_BPF_STORAGE_MAP_ID => {
                InetDiagSkBpfStorageAttributeValue::MapId(
                    parse_u32(payload).context("invalid BPF storage map ID")?,
                )
            }
            SK_DIAG_BPF_STORAGE_MAP_VALUE => {
                InetDiagSkBpfStorageAttributeValue::MapValue(
                    InetSkBpfStorageValue::new(payload.to_vec()),
                )
            }
            _ => InetDiagSkBpfStorageAttributeValue::Other(DefaultNla::new(
                buf.kind_bare(),
                payload.to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

fn parse_bpf_storage(
    payload: &[u8],
) -> Result<InetDiagSkBpfStorage, DecodeError> {
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(payload)? {
        attributes.push(
            InetDiagSkBpfStorageAttribute::parse(&nla)
                .context("invalid nested BPF storage attribute")?,
        );
    }
    Ok(InetDiagSkBpfStorage { attributes })
}

/// Decoded `INET_DIAG_SK_BPF_STORAGES` nested payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagSkBpfStorages {
    /// Per-map storage entries in wire order.
    pub attributes: Vec<InetDiagSkBpfStorageEntry>,
}

impl InetDiagSkBpfStorages {
    /// Construct a storage response from its entries.
    pub fn new(attributes: Vec<InetDiagSkBpfStorageEntry>) -> Self {
        Self { attributes }
    }
}

impl Emitable for InetDiagSkBpfStorages {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

/// One entry inside `INET_DIAG_SK_BPF_STORAGES`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagSkBpfStorageEntry {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// Decoded entry value.
    pub value: InetDiagSkBpfStorageEntryValue,
}

impl Default for InetDiagSkBpfStorageEntry {
    fn default() -> Self {
        Self {
            flags: NlaFlags::empty(),
            value: InetDiagSkBpfStorageEntryValue::Other(DefaultNla::new(
                SK_DIAG_BPF_STORAGE_REP_NONE,
                Vec::new(),
            )),
        }
    }
}

impl InetDiagSkBpfStorageEntry {
    /// Construct an entry with no NLA flags.
    pub const fn new(value: InetDiagSkBpfStorageEntryValue) -> Self {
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

/// Value of one entry inside `INET_DIAG_SK_BPF_STORAGES`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetDiagSkBpfStorageEntryValue {
    /// A populated socket BPF storage entry.
    Storage(InetDiagSkBpfStorage),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Nla for InetDiagSkBpfStorageEntry {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.value {
            InetDiagSkBpfStorageEntryValue::Storage(storage) => {
                storage.emit_nested(out)
            }
            InetDiagSkBpfStorageEntryValue::Other(attribute) => {
                attribute.emit_value(out)
            }
        }
    }

    fn kind(&self) -> u16 {
        let kind = match &self.value {
            InetDiagSkBpfStorageEntryValue::Storage(_) => SK_DIAG_BPF_STORAGE,
            InetDiagSkBpfStorageEntryValue::Other(attribute) => {
                attribute.kind()
            }
        };
        kind | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagSkBpfStorageEntry {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = if buf.kind_bare() == SK_DIAG_BPF_STORAGE {
            InetDiagSkBpfStorageEntryValue::Storage(
                parse_bpf_storage(buf.value())
                    .context("invalid SK_DIAG_BPF_STORAGE value")?,
            )
        } else {
            InetDiagSkBpfStorageEntryValue::Other(DefaultNla::new(
                buf.kind_bare(),
                buf.value().to_vec(),
            ))
        };
        Ok(Self { flags, value })
    }
}

fn parse_bpf_storages(
    payload: &[u8],
) -> Result<InetDiagSkBpfStorages, DecodeError> {
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(payload)? {
        attributes.push(
            InetDiagSkBpfStorageEntry::parse(&nla)
                .context("invalid nested BPF storage entry")?,
        );
    }
    Ok(InetDiagSkBpfStorages { attributes })
}

/// An inet sock-diag attribute, including its NLA type-word flags.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// The decoded attribute payload.
    pub value: InetDiagAttributeValue,
}

impl InetDiagAttribute {
    /// Construct an attribute with no NLA flags.
    pub const fn new(value: InetDiagAttributeValue) -> Self {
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

impl From<InetDiagAttributeValue> for InetDiagAttribute {
    fn from(value: InetDiagAttributeValue) -> Self {
        Self::new(value)
    }
}

impl Default for InetDiagAttribute {
    fn default() -> Self {
        Self::new(InetDiagAttributeValue::default())
    }
}

/// The decoded value of an inet sock-diag attribute.
// The largest variants are inline decoded UAPI structs; keep them unboxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetDiagAttributeValue {
    /// The memory information of the socket. This attribute is
    /// similar to [`InetDiagAttributeValue::MemInfo`] but provides less
    /// information. On recent kernels,
    /// [`InetDiagAttributeValue::MemInfo`] is used instead.
    // ref: https://patchwork.ozlabs.org/patch/154816/
    LegacyMemInfo(LegacyMemInfo),
    /// the TCP information
    TcpInfo(TcpInfo),
    /// The SCTP information. See [`SockDiagParseContext::with_protocol`].
    SctpInfo(SctpInfo),
    /// The MPTCP information. See [`SockDiagParseContext::with_protocol`].
    MptcpInfo(MptcpInfo),
    /// Vegas congestion-control information.
    VegasInfo(InetDiagVegasInfo),
    /// the congestion control algorithm used
    Congestion(String),
    /// the TOS of the socket.
    Tos(u8),
    /// the traffic class of the socket.
    Tc(u8),
    /// The memory information of the socket
    MemInfo(MemInfo),
    /// Shutdown state reported by `sk_shutdown`.
    Shutdown(ShutdownFlags),
    /// DCTCP congestion-control information.
    DctcpInfo(InetDiagDctcpInfo),
    /// The transport protocol.
    Protocol(IpProtocol),
    /// Whether the socket is IPv6 only, preserving the exact wire byte.
    SkV6Only(InetDiagSkV6Only),
    /// Local `sockaddr_storage` values, primarily for SCTP diagnostics.
    LocalAddresses(InetDiagAddressList),
    /// Peer `sockaddr_storage` values, primarily for SCTP diagnostics.
    PeerAddresses(InetDiagAddressList),
    /// 64-bit alignment padding emitted by the kernel.
    Padding(Vec<u8>),
    /// The mark of the socket.
    Mark(u32),
    /// BBR congestion-control information.
    BbrInfo(InetDiagBbrInfo),
    /// The class ID of the socket.
    ClassId(u32),
    /// TCP MD5 signature entries.
    Md5Signatures(InetDiagMd5Signatures),
    /// Upper-layer protocol information.
    UlpInfo(InetUlpInfo),
    /// Socket-local BPF storage data.
    SkBpfStorages(InetDiagSkBpfStorages),
    /// Unix cgroup v2 ID of the socket owner.
    CgroupId(u64),
    /// Packed `inet_diag_sockopt` flags.
    SocketOptions(InetDiagSocketOptions),
    /// other attribute
    Other(DefaultNla),
}

impl Default for InetDiagAttributeValue {
    fn default() -> Self {
        Self::Other(DefaultNla::new(INET_DIAG_NONE, Vec::new()))
    }
}

impl netlink_packet_core::Nla for InetDiagAttribute {
    fn kind(&self) -> u16 {
        self.value.kind() | self.flags.bits()
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_value(out)
    }
}

impl InetDiagAttributeValue {
    fn kind(&self) -> u16 {
        use self::InetDiagAttributeValue::*;
        match self {
            LegacyMemInfo(_) => INET_DIAG_MEMINFO,
            TcpInfo(_) | SctpInfo(_) | MptcpInfo(_) => INET_DIAG_INFO,
            VegasInfo(_) => INET_DIAG_VEGASINFO,
            Congestion(_) => INET_DIAG_CONG,
            Tos(_) => INET_DIAG_TOS,
            Tc(_) => INET_DIAG_TCLASS,
            MemInfo(_) => INET_DIAG_SKMEMINFO,
            Shutdown(_) => INET_DIAG_SHUTDOWN,
            DctcpInfo(_) => INET_DIAG_DCTCPINFO,
            Protocol(_) => INET_DIAG_PROTOCOL,
            SkV6Only(_) => INET_DIAG_SKV6ONLY,
            LocalAddresses(_) => INET_DIAG_LOCALS,
            PeerAddresses(_) => INET_DIAG_PEERS,
            Padding(_) => INET_DIAG_PAD,
            Mark(_) => INET_DIAG_MARK,
            BbrInfo(_) => INET_DIAG_BBRINFO,
            ClassId(_) => INET_DIAG_CLASS_ID,
            Md5Signatures(_) => INET_DIAG_MD5SIG,
            UlpInfo(_) => INET_DIAG_ULP_INFO,
            SkBpfStorages(_) => INET_DIAG_SK_BPF_STORAGES,
            CgroupId(_) => INET_DIAG_CGROUP_ID,
            SocketOptions(_) => INET_DIAG_SOCKOPT,
            Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::InetDiagAttributeValue::*;
        match self {
            LegacyMemInfo(value) => value.emit_nested(out)?,
            TcpInfo(value) => value.emit_nested(out)?,
            SctpInfo(value) => value.emit_nested(out)?,
            MptcpInfo(value) => value.emit_nested(out)?,
            VegasInfo(value) => value.emit_nested(out)?,
            Congestion(s) => {
                validate_utf8_c_string(
                    s,
                    TCP_CA_NAME_MAX_WITH_NUL,
                    "INET_DIAG_CONG",
                )?;
                append_bytes(out, s.as_bytes());
                out.push(0);
            }
            Tos(b) | Tc(b) => out.push(*b),
            Shutdown(flags) => out.push(flags.bits()),
            DctcpInfo(value) => value.emit_nested(out)?,
            Protocol(protocol) => {
                let value = u8::try_from(*protocol).map_err(|_| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "protocol {} cannot be encoded in \
                             INET_DIAG_PROTOCOL",
                            i32::from(*protocol)
                        ),
                    )
                })?;
                out.push(value);
            }
            SkV6Only(value) => out.push(value.as_u8()),
            LocalAddresses(value) | PeerAddresses(value) => {
                value.emit_nested(out)?
            }
            Padding(bytes) => append_bytes(out, bytes),
            MemInfo(value) => value.emit_nested(out)?,
            Mark(value) | ClassId(value) => append_u32(out, *value),
            BbrInfo(value) => value.emit_nested(out)?,
            Md5Signatures(value) => value.emit_nested(out)?,
            UlpInfo(value) => value.emit_nested(out)?,
            SkBpfStorages(value) => value.emit_nested(out)?,
            CgroupId(value) => append_u64(out, *value),
            SocketOptions(value) => value.emit_nested(out)?,
            Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagAttributeValue {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Self::parse_with_param(buf, SockDiagParseContext::default())
    }
}

/// Only [`SockDiagParseContext::protocol`] is used.
impl<'a> ParseableParametrized<NlaBuffer<'a>, SockDiagParseContext>
    for InetDiagAttributeValue
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        context: SockDiagParseContext,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            INET_DIAG_MEMINFO => {
                let err = "invalid INET_DIAG_MEMINFO value";
                Self::LegacyMemInfo(LegacyMemInfo::parse(payload).context(err)?)
            }
            INET_DIAG_INFO => {
                let err = "invalid INET_DIAG_INFO value";
                match context.protocol {
                    Some(IpProtocol::Sctp) => {
                        Self::SctpInfo(SctpInfo::parse(payload).context(err)?)
                    }
                    Some(IpProtocol::Mptcp) => {
                        Self::MptcpInfo(MptcpInfo::parse(payload).context(err)?)
                    }
                    _ => Self::TcpInfo(TcpInfo::parse(payload).context(err)?),
                }
            }
            INET_DIAG_VEGASINFO => Self::VegasInfo(
                InetDiagVegasInfo::parse(payload)
                    .context("invalid INET_DIAG_VEGASINFO value")?,
            ),
            INET_DIAG_CONG => Self::Congestion(parse_utf8_c_string(
                payload,
                TCP_CA_NAME_MAX_WITH_NUL,
                "INET_DIAG_CONG",
            )?),
            INET_DIAG_TOS => Self::Tos(
                parse_u8(payload).context("invalid INET_DIAG_TOS value")?,
            ),
            INET_DIAG_TCLASS => Self::Tc(
                parse_u8(payload).context("invalid INET_DIAG_TCLASS value")?,
            ),
            INET_DIAG_SKMEMINFO => {
                let err = "invalid INET_DIAG_SKMEMINFO value";
                Self::MemInfo(MemInfo::parse(payload).context(err)?)
            }
            INET_DIAG_SHUTDOWN => {
                Self::Shutdown(ShutdownFlags::from_bits_retain(
                    parse_u8(payload)
                        .context("invalid INET_DIAG_SHUTDOWN value")?,
                ))
            }
            INET_DIAG_DCTCPINFO => Self::DctcpInfo(
                InetDiagDctcpInfo::parse(payload)
                    .context("invalid INET_DIAG_DCTCPINFO value")?,
            ),
            INET_DIAG_PROTOCOL => Self::Protocol(
                parse_u8(payload)
                    .context("invalid INET_DIAG_PROTOCOL value")?
                    .into(),
            ),
            INET_DIAG_SKV6ONLY => Self::SkV6Only(InetDiagSkV6Only::new(
                parse_u8(payload)
                    .context("invalid INET_DIAG_SKV6ONLY value")?,
            )),
            INET_DIAG_LOCALS => {
                Self::LocalAddresses(InetDiagAddressList::parse(payload))
            }
            INET_DIAG_PEERS => {
                Self::PeerAddresses(InetDiagAddressList::parse(payload))
            }
            INET_DIAG_PAD => Self::Padding(payload.to_vec()),
            INET_DIAG_MARK => Self::Mark(
                parse_u32(payload).context("invalid INET_DIAG_MARK value")?,
            ),
            INET_DIAG_BBRINFO => Self::BbrInfo(
                InetDiagBbrInfo::parse(payload)
                    .context("invalid INET_DIAG_BBRINFO value")?,
            ),
            INET_DIAG_CLASS_ID => Self::ClassId(
                parse_u32(payload)
                    .context("invalid INET_DIAG_CLASS_ID value")?,
            ),
            INET_DIAG_MD5SIG => Self::Md5Signatures(
                InetDiagMd5Signatures::parse(payload)
                    .context("invalid INET_DIAG_MD5SIG value")?,
            ),
            INET_DIAG_ULP_INFO => Self::UlpInfo(
                parse_ulp_info(payload)
                    .context("invalid INET_DIAG_ULP_INFO value")?,
            ),
            INET_DIAG_SK_BPF_STORAGES => Self::SkBpfStorages(
                parse_bpf_storages(payload)
                    .context("invalid INET_DIAG_SK_BPF_STORAGES value")?,
            ),
            INET_DIAG_CGROUP_ID => Self::CgroupId(
                parse_u64(payload)
                    .context("invalid INET_DIAG_CGROUP_ID value")?,
            ),
            INET_DIAG_SOCKOPT => Self::SocketOptions(
                InetDiagSocketOptions::parse(payload)
                    .context("invalid INET_DIAG_SOCKOPT value")?,
            ),
            _ => {
                Self::Other(DefaultNla::new(buf.kind_bare(), payload.to_vec()))
            }
        })
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Self::parse_with_param(buf, SockDiagParseContext::default())
    }
}

/// Only [`SockDiagParseContext::protocol`] is used.
impl<'a> ParseableParametrized<NlaBuffer<'a>, SockDiagParseContext>
    for InetDiagAttribute
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        context: SockDiagParseContext,
    ) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = InetDiagAttributeValue::parse_with_param(buf, context)
            .context("failed to parse inet diagnostic attribute")?;
        Ok(Self { flags, value })
    }
}

/// Return the protocol named by the first `INET_DIAG_PROTOCOL` attribute.
///
/// A malformed value is ignored here and rejected once it is decoded.
pub(crate) fn reported_protocol(
    mut nlas: NlasIterator<'_>,
) -> Option<IpProtocol> {
    nlas.find(|nla| nla.kind_bare() == INET_DIAG_PROTOCOL)
        .and_then(|nla| parse_u8(nla.value()).ok())
        .map(IpProtocol::from)
}

/// Return whether there are local or peer addresses, which Linux reports for
/// SCTP sockets only.
pub(crate) fn has_sctp_addresses(mut nlas: NlasIterator<'_>) -> bool {
    nlas.any(|nla| {
        matches!(nla.kind_bare(), INET_DIAG_LOCALS | INET_DIAG_PEERS)
    })
}

/// Return whether there are peer addresses, which Linux reports for SCTP
/// associations but not for the sockets they belong to.
pub(crate) fn has_sctp_peer_addresses(mut nlas: NlasIterator<'_>) -> bool {
    nlas.any(|nla| nla.kind_bare() == INET_DIAG_PEERS)
}

#[cfg(test)]
mod tests {
    use super::{
        InetDiagAddressList, InetDiagAttribute, InetDiagAttributeValue,
        InetDiagBbrInfo, InetDiagDctcpInfo, InetDiagMd5Sig,
        InetDiagMd5Signatures, InetDiagSocketAddress,
        InetDiagSocketExtendedOptionFlags, InetDiagSocketOptionFlags,
        InetDiagSocketOptions, InetDiagVegasInfo, InetTlsCipher, InetTlsConfig,
        InetTlsVersion, InetUlpInfo, InetUlpInfoAttribute,
        InetUlpInfoAttributeValue, InetUlpMptcpAttribute,
        InetUlpMptcpAttributeValue, InetUlpMptcpInfo, InetUlpTlsAttribute,
        InetUlpTlsAttributeValue, InetUlpTlsInfo, MptcpSubflowFlags,
        INET_DIAG_SOCKOPT,
    };
    use netlink_packet_core::{
        DefaultNla, Emitable, Nla, NlaBuffer, Parseable,
    };
    use std::net::SocketAddr;

    use crate::{types::NlaFlags, AddressFamily};

    fn round_trip(attribute: &InetDiagAttribute) {
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        let parsed =
            InetDiagAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(&parsed, attribute);
    }

    /// Frame `value` with an NLA header in the target byte order.
    fn raw_nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        DefaultNla::new(kind, value.to_vec())
            .emit(&mut raw)
            .unwrap();
        raw
    }

    #[test]
    fn socket_option_bitfields_follow_target_abi_byte_order() {
        let first = InetDiagSocketOptionFlags::RECV_ERR
            | InetDiagSocketOptionFlags::HDR_INCL
            | InetDiagSocketOptionFlags::MC_ALL;
        let second = InetDiagSocketExtendedOptionFlags::BIND_ADDRESS_NO_PORT
            | InetDiagSocketExtendedOptionFlags::DEFER_CONNECT;
        let expected_first = if cfg!(target_endian = "big") {
            0x92
        } else {
            0x49
        };
        let expected_second = if cfg!(target_endian = "big") {
            0xa0
        } else {
            0x05
        };
        let unused_second = if cfg!(target_endian = "big") {
            0x1f
        } else {
            0xf8
        };
        let wire_second = expected_second | unused_second;
        assert_eq!(first.bits(), expected_first);
        assert_eq!(second.bits(), expected_second);

        let raw = raw_nla(INET_DIAG_SOCKOPT, &[expected_first, wire_second]);
        let attribute =
            InetDiagAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        let InetDiagAttributeValue::SocketOptions(options) = &attribute.value
        else {
            panic!("expected socket options");
        };
        assert_eq!(options.flags, first);
        assert_eq!(
            options.extended_flags,
            InetDiagSocketExtendedOptionFlags::from_bits_retain(wire_second)
        );
        assert!(options.extended_flags.contains(second));
        assert!(options.remains.is_empty());

        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }

    // `INET_DIAG_SOCKOPT` values from `nlmon` captures of `ss -4 -tan` and
    // `ss -4 -wan` on Linux 7.3.10 x86_64 and Linux 7.3.11 s390x. Both
    // kernels had the same sockets, each changing one option from its
    // protocol's defaults so that every flag is checked against its own bit.
    #[test]
    fn captured_socket_options_match_kernel_bitfield_layout() {
        type Flags = InetDiagSocketOptionFlags;
        type Extended = InetDiagSocketExtendedOptionFlags;

        let none = Extended::empty();
        let raw = Flags::MC_LOOP | Flags::MC_ALL;
        let tcp = raw | Flags::IS_ICSK;
        for (x86_64, s390x, flags, extended_flags) in [
            ([0x52, 0x00], [0x4a, 0x00], tcp, none),
            ([0x53, 0x00], [0xca, 0x00], tcp | Flags::RECV_ERR, none),
            ([0x56, 0x00], [0x6a, 0x00], tcp | Flags::FREE_BIND, none),
            ([0x72, 0x00], [0x4e, 0x00], tcp | Flags::TRANSPARENT, none),
            ([0x42, 0x00], [0x42, 0x00], tcp - Flags::MC_LOOP, none),
            ([0x12, 0x00], [0x48, 0x00], tcp - Flags::MC_ALL, none),
            (
                [0x52, 0x01],
                [0x4a, 0x80],
                tcp,
                Extended::BIND_ADDRESS_NO_PORT,
            ),
            ([0x52, 0x02], [0x4a, 0x40], tcp, Extended::RECV_ERR_RFC4884),
            ([0x52, 0x04], [0x4a, 0x20], tcp, Extended::DEFER_CONNECT),
            ([0x50, 0x00], [0x0a, 0x00], raw, none),
            ([0x58, 0x00], [0x1a, 0x00], raw | Flags::HDR_INCL, none),
            ([0xd0, 0x00], [0x0b, 0x00], raw | Flags::NODE_FRAG, none),
        ] {
            let wire = if cfg!(target_endian = "big") {
                s390x
            } else {
                x86_64
            };
            let nla = raw_nla(INET_DIAG_SOCKOPT, &wire);
            let attribute =
                InetDiagAttribute::parse(&NlaBuffer::new(&nla).unwrap())
                    .unwrap();
            assert_eq!(
                attribute.value,
                InetDiagAttributeValue::SocketOptions(
                    InetDiagSocketOptions::new(flags, extended_flags)
                )
            );

            let mut emitted = Vec::new();
            attribute.emit(&mut emitted).unwrap();
            assert_eq!(emitted, nla);
        }
    }

    #[test]
    fn socket_options_parser_retains_remaining_bytes() {
        let raw = [0x12, 0x03, 0xaa, 0xbb];
        let options = InetDiagSocketOptions::parse(&raw).unwrap();
        assert_eq!(options.flags.bits(), 0x12);
        assert_eq!(options.extended_flags.bits(), 0x03);
        assert_eq!(options.remains, [0xaa, 0xbb]);

        let mut emitted = Vec::new();
        options.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }

    #[test]
    fn congestion_control_attributes_round_trip_with_trailing_bytes() {
        let mut vegas = InetDiagVegasInfo::new(1, 7, 42, 31);
        vegas.remains = vec![0xaa, 0xbb];
        let mut dctcp = InetDiagDctcpInfo::new(1, 2, 3, 4, 5);
        dctcp.remains = vec![0xcc];
        let mut bbr = InetDiagBbrInfo::new(0x0000_0007_a120_0000, 11, 739, 739);
        bbr.remains = vec![0xdd, 0xee];

        for attribute in [
            InetDiagAttribute::new(InetDiagAttributeValue::VegasInfo(vegas)),
            InetDiagAttribute::new(InetDiagAttributeValue::DctcpInfo(dctcp)),
            InetDiagAttribute::new(InetDiagAttributeValue::BbrInfo(bbr)),
        ] {
            round_trip(&attribute);
        }
    }

    #[test]
    fn socket_address_lists_round_trip_every_wire_byte() {
        let v4 = InetDiagSocketAddress::from_socket_addr(
            "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
        );
        assert_eq!(v4.family(), AddressFamily::Inet);
        assert_eq!(v4.port(), Some(443));
        assert_eq!(v4.ip_address(), Some("192.0.2.10".parse().unwrap()));

        let v6 = InetDiagSocketAddress::from_socket_addr(
            "[2001:db8::1]:8443".parse::<SocketAddr>().unwrap(),
        );
        assert_eq!(v6.family(), AddressFamily::Inet6);
        assert_eq!(v6.port(), Some(8443));
        assert_eq!(v6.ip_address(), Some("2001:db8::1".parse().unwrap()));

        let unknown = InetDiagSocketAddress::new([0x5a; 128]);
        assert_eq!(unknown.port(), None);
        assert_eq!(unknown.ip_address(), None);

        let mut list = InetDiagAddressList::new(vec![v4, v6, unknown]);
        list.remains = vec![1, 2, 3];
        let local = InetDiagAttribute::new(
            InetDiagAttributeValue::LocalAddresses(list.clone()),
        )
        .with_flags(NlaFlags::from_bits_retain(0x4000));
        round_trip(&local);

        let InetDiagAttributeValue::LocalAddresses(parsed) = &local.value
        else {
            panic!("expected a local address list");
        };
        assert_eq!(parsed, &list);
        let mut expected_prefix = [0u8; 8];
        expected_prefix[..2]
            .copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        expected_prefix[2..4].copy_from_slice(&443u16.to_be_bytes());
        expected_prefix[4..8].copy_from_slice(&[192, 0, 2, 10]);
        assert_eq!(&parsed.addresses[0].as_bytes()[..8], &expected_prefix);
    }

    #[test]
    fn md5_signature_entries_and_lists_round_trip() {
        let mut address = [0u8; 16];
        address[..4].copy_from_slice(&[192, 0, 2, 20]);
        let entry =
            InetDiagMd5Sig::new(AddressFamily::Inet, 32, address, b"secret")
                .unwrap();
        assert_eq!(entry.family(), AddressFamily::Inet);
        assert_eq!(entry.prefix_length(), 32);
        assert_eq!(entry.key_length(), 6);
        assert_eq!(entry.key(), b"secret");
        assert_eq!(entry.ip_address(), Some("192.0.2.20".parse().unwrap()));

        let mut signatures =
            InetDiagMd5Signatures::new(vec![entry.clone(), entry]);
        signatures.remains = vec![0xaa, 0xbb];
        let attribute = InetDiagAttribute::new(
            InetDiagAttributeValue::Md5Signatures(signatures.clone()),
        );
        round_trip(&attribute);

        let InetDiagAttributeValue::Md5Signatures(parsed) = &attribute.value
        else {
            panic!("expected MD5 signatures");
        };
        assert_eq!(parsed, &signatures);

        assert!(InetDiagMd5Sig::new(
            AddressFamily::Inet,
            32,
            address,
            &[0; 81]
        )
        .is_err());

        let mut invalid = [0u8; 100];
        invalid[2..4].copy_from_slice(&81u16.to_ne_bytes());
        assert!(InetDiagMd5Signatures::parse(&invalid).is_err());
    }

    #[test]
    fn padding_attribute_preserves_any_payload() {
        for payload in [Vec::new(), vec![0xaa, 0xbb]] {
            let attribute = InetDiagAttribute::new(
                InetDiagAttributeValue::Padding(payload),
            );
            round_trip(&attribute);
        }
    }

    #[test]
    fn nested_tls_attributes_round_trip_and_preserve_unknowns() {
        for version in [
            InetTlsVersion::Tls12,
            InetTlsVersion::Tls13,
            InetTlsVersion::Other(0x1234),
        ] {
            assert_eq!(InetTlsVersion::from_u16(version.as_u16()), version);
        }
        for cipher in [
            InetTlsCipher::AesGcm128,
            InetTlsCipher::AesGcm256,
            InetTlsCipher::AesCcm128,
            InetTlsCipher::ChaCha20Poly1305,
            InetTlsCipher::Sm4Gcm,
            InetTlsCipher::Sm4Ccm,
            InetTlsCipher::AriaGcm128,
            InetTlsCipher::AriaGcm256,
            InetTlsCipher::Other(0xffff),
        ] {
            assert_eq!(InetTlsCipher::from_u16(cipher.as_u16()), cipher);
        }
        for config in [
            InetTlsConfig::Unconfigured,
            InetTlsConfig::Base,
            InetTlsConfig::Software,
            InetTlsConfig::Hardware,
            InetTlsConfig::HardwareRecord,
            InetTlsConfig::Other(9),
        ] {
            assert_eq!(InetTlsConfig::from_u16(config.as_u16()), config);
        }

        let tls = InetUlpTlsInfo::new(vec![
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Unspec(vec![
                0xaa,
            ])),
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Version(
                InetTlsVersion::Tls13,
            ))
            .with_flags(NlaFlags::NESTED | NlaFlags::NET_BYTE_ORDER),
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Cipher(
                InetTlsCipher::Other(0x1234),
            )),
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::TxConfig(
                InetTlsConfig::HardwareRecord,
            )),
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::RxConfig(
                InetTlsConfig::Other(9),
            )),
            InetUlpTlsAttribute::new(
                InetUlpTlsAttributeValue::ZeroCopyReadOnlyTx(vec![0xbb]),
            ),
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::RxNoPad(vec![
                0xcc,
            ])),
            InetUlpTlsAttribute::new(
                InetUlpTlsAttributeValue::TxMaxPayloadLength(0x4000),
            ),
            InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Other(
                DefaultNla::new(99, vec![0xdd, 0xee]),
            )),
        ]);
        assert_eq!(tls.version(), Some(InetTlsVersion::Tls13));
        assert_eq!(tls.cipher(), Some(InetTlsCipher::Other(0x1234)));
        assert_eq!(tls.tx_config(), Some(InetTlsConfig::HardwareRecord));
        assert_eq!(tls.rx_config(), Some(InetTlsConfig::Other(9)));
        assert!(tls.has_zero_copy_read_only_tx());
        assert!(tls.has_rx_no_pad());
        assert_eq!(tls.tx_max_payload_length(), Some(0x4000));

        let outer = InetDiagAttribute::new(InetDiagAttributeValue::UlpInfo(
            InetUlpInfo::new(vec![
                InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Name(
                    "tls".to_owned(),
                )),
                InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Tls(
                    tls.clone(),
                )),
                InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Other(
                    DefaultNla::new(99, vec![1, 2, 3]),
                ))
                .with_flags(NlaFlags::NESTED),
            ]),
        ))
        .with_flags(NlaFlags::NESTED);
        round_trip(&outer);
    }

    #[test]
    fn nested_mptcp_attributes_round_trip_and_preserve_unknowns() {
        let flags = MptcpSubflowFlags::from_bits_retain(0xffff_ffff);
        assert_eq!(flags.bits(), 0xffff_ffff);
        let mptcp = InetUlpMptcpInfo::new(vec![
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Unspec(
                vec![0xaa],
            )),
            InetUlpMptcpAttribute::new(
                InetUlpMptcpAttributeValue::TokenRemote(u32::MAX),
            ),
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::TokenLocal(
                2,
            )),
            InetUlpMptcpAttribute::new(
                InetUlpMptcpAttributeValue::RelativeWriteSequence(3),
            ),
            InetUlpMptcpAttribute::new(
                InetUlpMptcpAttributeValue::MapSequence(u64::MAX),
            ),
            InetUlpMptcpAttribute::new(
                InetUlpMptcpAttributeValue::MapSubflowSequence(5),
            ),
            InetUlpMptcpAttribute::new(
                InetUlpMptcpAttributeValue::SubflowSequenceOffset(6),
            ),
            InetUlpMptcpAttribute::new(
                InetUlpMptcpAttributeValue::MapDataLength(7),
            )
            .with_flags(NlaFlags::NET_BYTE_ORDER),
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Flags(
                flags,
            )),
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::RemoteId(8)),
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::LocalId(9)),
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Padding(
                vec![0xbb],
            )),
            InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Other(
                DefaultNla::new(99, vec![0xcc, 0xdd]),
            )),
        ]);
        assert_eq!(mptcp.token_remote(), Some(u32::MAX));
        assert_eq!(mptcp.token_local(), Some(2));
        assert_eq!(mptcp.relative_write_sequence(), Some(3));
        assert_eq!(mptcp.flags(), Some(flags));
        assert_eq!(mptcp.map_sequence(), Some(u64::MAX));
        assert_eq!(mptcp.map_subflow_sequence(), Some(5));
        assert_eq!(mptcp.subflow_sequence_offset(), Some(6));
        assert_eq!(mptcp.map_data_length(), Some(7));
        assert_eq!(mptcp.remote_id(), Some(8));
        assert_eq!(mptcp.local_id(), Some(9));

        let outer = InetDiagAttribute::new(InetDiagAttributeValue::UlpInfo(
            InetUlpInfo::new(vec![
                InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Name(
                    "mptcp".to_owned(),
                )),
                InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Mptcp(
                    mptcp.clone(),
                )),
            ]),
        ))
        .with_flags(NlaFlags::NESTED);
        round_trip(&outer);
    }

    #[test]
    fn nested_known_scalar_attributes_reject_wrong_lengths() {
        let short_tls_version = raw_nla(1, &[0x03]);
        assert!(InetUlpTlsAttribute::parse(
            &NlaBuffer::new(&short_tls_version).unwrap()
        )
        .is_err());

        let short_mptcp_sequence = raw_nla(4, &[1, 2, 3, 4]);
        assert!(InetUlpMptcpAttribute::parse(
            &NlaBuffer::new(&short_mptcp_sequence).unwrap()
        )
        .is_err());
    }
}
