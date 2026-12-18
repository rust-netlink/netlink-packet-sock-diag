// SPDX-License-Identifier: MIT

use std::{convert::TryFrom, mem::size_of};

use netlink_packet_core::{
    append_u32, parse_string, parse_u32, parse_u8, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeErrorKind, ErrorContext, IpProtocol, Nla,
    NlaBuffer, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    constants::*,
    types::{NlaFlags, ShutdownFlags, SocketState},
};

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
    /// Construct memory counters with every field set to zero.
    pub fn new(receive_queue: u32, send_queue: u32) -> Self {
        Self {
            receive_queue,
            bottom_send_queue: 0,
            cache: 0,
            send_queue,
        }
    }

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
    /// which is reported by the `bottow_send_queue` (known as
    /// `sk_wmem_alloc` in the kernel).
    ///
    /// For a TCP socket, if the congestion window is small, the
    /// kernel will move the data fron the socket send queue to the
    /// QDisc queues more slowly. Thus, if the process sends of lot of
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
    /// pool. This attribute is known as `sk_fwd_alloc` in the kernel.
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
        let (words, remainder) = payload.as_chunks::<4>();
        if !remainder.is_empty() {
            return Err(DecodeError::from(
                "INET_DIAG_SKMEMINFO is not word-aligned",
            ));
        }
        let word = |index: usize| -> Result<u32, DecodeError> {
            words
                .get(index)
                .copied()
                .map(u32::from_ne_bytes)
                .ok_or_else(|| {
                    DecodeError::buffer_too_small(
                        payload.len(),
                        (index + 1) * size_of::<u32>(),
                    )
                })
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
    #[cfg(feature = "rich_nlas")]
    TcpInfo(TcpInfo),
    #[cfg(not(feature = "rich_nlas"))]
    TcpInfo(Vec<u8>),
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
    /// The transport protocol.
    Protocol(IpProtocol),
    /// Whether the socket is IPv6 only
    SkV6Only(bool),
    /// The mark of the socket.
    Mark(u32),
    /// The class ID of the socket.
    ClassId(u32),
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
            TcpInfo(_) => INET_DIAG_INFO,
            Congestion(_) => INET_DIAG_CONG,
            Tos(_) => INET_DIAG_TOS,
            Tc(_) => INET_DIAG_TCLASS,
            MemInfo(_) => INET_DIAG_SKMEMINFO,
            Shutdown(_) => INET_DIAG_SHUTDOWN,
            Protocol(_) => INET_DIAG_PROTOCOL,
            SkV6Only(_) => INET_DIAG_SKV6ONLY,
            Mark(_) => INET_DIAG_MARK,
            ClassId(_) => INET_DIAG_CLASS_ID,
            Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::InetDiagAttributeValue::*;
        match self {
            LegacyMemInfo(value) => value.emit_nested(out)?,
            #[cfg(feature = "rich_nlas")]
            TcpInfo(value) => value.emit_nested(out)?,
            #[cfg(not(feature = "rich_nlas"))]
            TcpInfo(bytes) => append_bytes(out, &bytes[..]),
            Congestion(s) => {
                append_bytes(out, s.as_bytes());
                out.push(0);
            }
            Tos(b) | Tc(b) => out.push(*b),
            Shutdown(flags) => out.push(flags.bits()),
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
            SkV6Only(value) => out.push((*value).into()),
            MemInfo(value) => value.emit_nested(out)?,
            Mark(value) | ClassId(value) => append_u32(out, *value),
            Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagAttributeValue {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            INET_DIAG_MEMINFO => {
                let err = "invalid INET_DIAG_MEMINFO value";
                Self::LegacyMemInfo(LegacyMemInfo::parse(payload).context(err)?)
            }
            #[cfg(feature = "rich_nlas")]
            INET_DIAG_INFO => {
                let err = "invalid INET_DIAG_INFO value";
                Self::TcpInfo(TcpInfo::parse(payload).context(err)?)
            }
            #[cfg(not(feature = "rich_nlas"))]
            INET_DIAG_INFO => Self::TcpInfo(payload.to_vec()),
            INET_DIAG_CONG => Self::Congestion(
                parse_string(payload)
                    .context("invalid INET_DIAG_CONG value")?,
            ),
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
            INET_DIAG_PROTOCOL => Self::Protocol(
                parse_u8(payload)
                    .context("invalid INET_DIAG_PROTOCOL value")?
                    .into(),
            ),
            INET_DIAG_SKV6ONLY => Self::SkV6Only(
                parse_u8(payload)
                    .context("invalid INET_DIAG_SKV6ONLY value")?
                    != 0,
            ),
            INET_DIAG_MARK => Self::Mark(
                parse_u32(payload).context("invalid INET_DIAG_MARK value")?,
            ),
            INET_DIAG_CLASS_ID => Self::ClassId(
                parse_u32(payload)
                    .context("invalid INET_DIAG_CLASS_ID value")?,
            ),
            _ => {
                Self::Other(DefaultNla::new(buf.kind_bare(), payload.to_vec()))
            }
        })
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = InetDiagAttributeValue::parse(buf)
            .context("failed to parse inet diagnostic attribute")?;
        Ok(Self { flags, value })
    }
}

#[cfg(feature = "rich_nlas")]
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
    // State of the TCP connection. This should be set to one of the
    // `TCP_*` constants: `TCP_ESTABLISHED`, `TCP_SYN_SENT`, etc. This
    // attribute is known as `tcpi_state` in the kernel.
    state: u8,
    // State of congestion avoidance. Sender's congestion state
    // indicating normal or abnormal situations in the last round of
    // packets sent. The state is driven by the ACK information and
    // timer events. This should be set to one of the `TCP_CA_*`
    // constants. This attribute is known as `tcpi_ca_state` in the
    // kernel.
    congestion_avoidance_state: u8,
    // Number of retranmissions on timeout invoked. This attribute is
    // known as `tcpi_retransmits` in the kernel.
    retransmits: u8,
    // Number of window or keep alive probes sent. This attribute is
    // known as `tcpi_probes`.
    probes: u8,
    // Number of times the retransmission backoff timer invoked
    backoff: u8,
    options: u8,
    wscale: u8,
    delivery_rate_app_limited: u8,

    rto: u32,
    ato: u32,
    snd_mss: u32,
    rcv_mss: u32,

    unacked: u32,
    sacked: u32,
    lost: u32,
    retrans: u32,
    fackets: u32,

    // Times
    last_data_sent: u32,
    last_ack_sent: u32,
    last_data_recv: u32,
    last_ack_recv: u32,

    // Metrics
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
    bytes_acked: u64,    // RFC4898 tcpEStatsAppHCThruOctetsAcked
    bytes_received: u64, // RFC4898 tcpEStatsAppHCThruOctetsReceived
    segs_out: u32,       // RFC4898 tcpEStatsPerfSegsOut
    segs_in: u32,        // RFC4898 tcpEStatsPerfSegsIn

    notsent_bytes: u32,
    min_rtt: u32,
    data_segs_in: u32,  // RFC4898 tcpEStatsDataSegsIn
    data_segs_out: u32, // RFC4898 tcpEStatsDataSegsOut

    delivery_rate: u64,

    busy_time: u64,      // Time (usec) busy sending data
    rwnd_limited: u64,   // Time (usec) limited by receive window
    sndbuf_limited: u64, // Time (usec) limited by send buffer

    delivered: u32,
    delivered_ce: u32,

    bytes_sent: u64,    // RFC4898 tcpEStatsPerfHCDataOctetsOut
    bytes_retrans: u64, // RFC4898 tcpEStatsPerfOctetsRetrans
    dsack_dups: u32,    // RFC4898 tcpEStatsStackDSACKDups
    reord_seen: u32,    // reordering events seen
    rcv_ooopack: u32,   // Out-of-order packets received
    snd_wnd: u32,       /* peer's advertised receive window after scaling
                         * (bytes) */
}

// https://unix.stackexchange.com/questions/542712/detailed-output-of-ss-command

#[cfg(feature = "rich_nlas")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct TcpInfo {
    /// State of the TCP connection: one of `TCP_ESTABLISHED`,
    /// `TCP_SYN_SENT`, `TP_SYN_RECV`, `TCP_FIN_WAIT1`,
    /// `TCP_FIN_WAIT2` `TCP_TIME_WAIT`, `TCP_CLOSE`,
    /// `TCP_CLOSE_WAIT`, `TCP_LAST_ACK` `TCP_LISTEN`, `TCP_CLOSING`.
    pub state: SocketState,
    /// Congestion algorithm state: one of `TCP_CA_OPEN`,
    /// `TCP_CA_DISORDER`, `TCP_CA_CWR`, `TCP_CA_RECOVERY`,
    /// `TCP_CA_LOSS`
    pub ca_state: u8,
    /// Number of retransmits since the last ACK
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    pub options: u8,
    // First 4 bits are snd_wscale, last 4 bits rcv_wscale
    pub wscale: u8,
    /// A boolean indicating if the goodput was measured when the
    /// socket's throughput was limited by the sending application.
    /// tcpi_delivery_rate_app_limited:1, tcpi_fastopen_client_fail:2
    pub delivery_rate_app_limited: u8,

    /// Value of the RTO (Retransmission TimeOut) timer. This value is
    /// calculated using the RTT.
    pub rto: u32,
    /// Value of the ATO (ACK TimeOut) timer.
    pub ato: u32,
    /// MSS (Maximum Segment Size). Not shure how it differs from
    /// `advmss`.
    pub snd_mss: u32,
    /// MSS (Maximum Segment Size) advertised by peer
    pub rcv_mss: u32,

    /// Number of segments that have not been ACKnowledged yet, ie the
    /// number of in-flight segments.
    pub unacked: u32,
    /// Number of segments that have been SACKed
    pub sacked: u32,
    /// Number of segments that have been lost
    pub lost: u32,
    /// Number of segments that are currently being retransmitted
    pub retrans: u32,
    /// Number of segments that have been FACKed
    pub fackets: u32,

    pub last_data_sent: u32,
    pub last_ack_sent: u32,
    pub last_data_recv: u32,
    pub last_ack_recv: u32,

    pub pmtu: u32,
    pub rcv_ssthresh: u32,
    /// RTT (Round Trip Time). There RTT is the time between the
    /// moment a segment is sent out and the moment it is
    /// acknowledged. There are different kinds of RTT values, and I
    /// don't know which one this value corresponds to: mRTT (measured
    /// RTT), sRTT (smoothed RTT), RTTd (deviated RTT), etc.
    pub rtt: u32,
    /// RTT variance (or variation?)
    pub rttvar: u32,
    /// Slow-Start Threshold
    pub snd_ssthresh: u32,
    /// Size of the congestion window
    pub snd_cwnd: u32,
    /// MSS advertised by this peer
    pub advmss: u32,

    pub reordering: u32,

    pub rcv_rtt: u32,
    pub rcv_space: u32,

    /// Number of segments that have been retransmitted during lifetime of the
    /// socket
    pub total_retrans: u32,

    pub pacing_rate: u64,
    pub max_pacing_rate: u64,
    pub bytes_acked: u64, // RFC4898 tcpEStatsAppHCThruOctetsAcked
    pub bytes_received: u64, // RFC4898 tcpEStatsAppHCThruOctetsReceived
    pub segs_out: u32,    // RFC4898 tcpEStatsPerfSegsOut
    pub segs_in: u32,     // RFC4898 tcpEStatsPerfSegsIn

    pub notsent_bytes: u32,
    pub min_rtt: u32,
    pub data_segs_in: u32,  // RFC4898 tcpEStatsDataSegsIn
    pub data_segs_out: u32, // RFC4898 tcpEStatsDataSegsOut

    /// The most recent goodput, as measured by tcp_rate_gen(). If the
    /// socket is limited by the sending application (e.g., no data to
    /// send), it reports the highest measurement instead of the most
    /// recent. The unit is bytes per second (like other rate fields
    /// in tcp_info).
    pub delivery_rate: u64,

    pub busy_time: u64,      // Time (usec) busy sending data
    pub rwnd_limited: u64,   // Time (usec) limited by receive window
    pub sndbuf_limited: u64, // Time (usec) limited by send buffer

    pub delivered: u32,
    pub delivered_ce: u32,

    pub bytes_sent: u64, // RFC4898 tcpEStatsPerfHCDataOctetsOut
    pub bytes_retrans: u64, // RFC4898 tcpEStatsPerfOctetsRetrans
    pub dsack_dups: u32, // RFC4898 tcpEStatsStackDSACKDups
    /// reordering events seen
    pub reord_seen: u32,

    /// Out-of-order packets received
    pub rcv_ooopack: u32,
    /// peer's advertised receive window after scaling (bytes)
    pub snd_wnd: u32,
}

#[cfg(feature = "rich_nlas")]
impl TcpInfo {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            TcpInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<TcpInfoBuffer>(),
                )
            })?;
        Ok(Self {
            state: SocketState::from(raw.state),
            ca_state: raw.congestion_avoidance_state,
            retransmits: raw.retransmits,
            probes: raw.probes,
            backoff: raw.backoff,
            options: raw.options,
            wscale: raw.wscale,
            delivery_rate_app_limited: raw.delivery_rate_app_limited,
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
        })
    }
}

#[cfg(feature = "rich_nlas")]
impl From<&TcpInfo> for TcpInfoBuffer {
    fn from(value: &TcpInfo) -> Self {
        Self {
            state: value.state.into(),
            congestion_avoidance_state: value.ca_state,
            retransmits: value.retransmits,
            probes: value.probes,
            backoff: value.backoff,
            options: value.options,
            wscale: value.wscale,
            delivery_rate_app_limited: value.delivery_rate_app_limited,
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
        }
    }
}

#[cfg(feature = "rich_nlas")]
impl Emitable for TcpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TcpInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
