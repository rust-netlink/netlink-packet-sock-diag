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
    inet::tcp_info::TcpInfo,
    types::{NlaFlags, ShutdownFlags},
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
    TcpInfo(TcpInfo),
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
            TcpInfo(value) => value.emit_nested(out)?,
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
            INET_DIAG_INFO => {
                let err = "invalid INET_DIAG_INFO value";
                Self::TcpInfo(TcpInfo::parse(payload).context(err)?)
            }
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
