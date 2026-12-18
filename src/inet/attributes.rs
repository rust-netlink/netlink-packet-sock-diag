// SPDX-License-Identifier: MIT

use std::{convert::TryFrom, ffi::CStr, mem::size_of};

use bitflags::bitflags;
use netlink_packet_core::{
    append_u32, append_u64, parse_u32, parse_u64, parse_u8, DecodeError,
    DefaultNla, EmitWriter, Emitable, EncodeErrorKind, ErrorContext,
    IpProtocol, Nla, NlaBuffer, NlasIterator, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    inet::tcp_info::TcpInfo,
    types::{NlaFlags, ShutdownFlags},
};

use netlink_packet_core::{append_bytes, EncodeError};

const INET_DIAG_NONE: u16 = 0;
const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_TOS: u16 = 5;
const INET_DIAG_TCLASS: u16 = 6;
const INET_DIAG_SKMEMINFO: u16 = 7;
const INET_DIAG_SHUTDOWN: u16 = 8;
const INET_DIAG_PROTOCOL: u16 = 10;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_CLASS_ID: u16 = 17;
const INET_DIAG_ULP_INFO: u16 = 19;
const INET_DIAG_SK_BPF_STORAGES: u16 = 20;
const INET_DIAG_CGROUP_ID: u16 = 21;
const INET_DIAG_SOCKOPT: u16 = 22;

const INET_ULP_INFO_UNSPEC: u16 = 0;
const INET_ULP_INFO_NAME: u16 = 1;
const INET_ULP_INFO_TLS: u16 = 2;
const INET_ULP_INFO_MPTCP: u16 = 3;

const SK_DIAG_BPF_STORAGE_REP_NONE: u16 = 0;
const SK_DIAG_BPF_STORAGE: u16 = 1;
const SK_DIAG_BPF_STORAGE_PAD: u16 = 1;
const SK_DIAG_BPF_STORAGE_MAP_ID: u16 = 2;
const SK_DIAG_BPF_STORAGE_MAP_VALUE: u16 = 3;

const TCP_CA_NAME_MAX_WITH_NUL: usize = 16;
const TCP_ULP_NAME_MAX_WITH_NUL: usize = 16;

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

/// A raw nested TLS information payload inside `INET_DIAG_ULP_INFO`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetUlpTlsInfo {
    bytes: Vec<u8>,
}

impl InetUlpTlsInfo {
    /// Construct from exact nested attribute bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Return the exact nested attribute bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Emitable for InetUlpTlsInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.bytes);
        Ok(())
    }
}

/// A raw nested MPTCP information payload inside `INET_DIAG_ULP_INFO`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetUlpMptcpInfo {
    bytes: Vec<u8>,
}

impl InetUlpMptcpInfo {
    /// Construct from exact nested attribute bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Return the exact nested attribute bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Emitable for InetUlpMptcpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.bytes);
        Ok(())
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
                InetUlpTlsInfo::new(payload.to_vec()),
            ),
            INET_ULP_INFO_MPTCP => InetUlpInfoAttributeValue::Mptcp(
                InetUlpMptcpInfo::new(payload.to_vec()),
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
// TcpInfo is an inline decoded UAPI struct; keep the variant unboxed.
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
    /// Whether the socket is IPv6 only, preserving the exact wire byte.
    SkV6Only(InetDiagSkV6Only),
    /// The mark of the socket.
    Mark(u32),
    /// The class ID of the socket.
    ClassId(u32),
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
            MemInfo(value) => value.emit_nested(out)?,
            Mark(value) | ClassId(value) => append_u32(out, *value),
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
            INET_DIAG_PROTOCOL => Self::Protocol(
                parse_u8(payload)
                    .context("invalid INET_DIAG_PROTOCOL value")?
                    .into(),
            ),
            INET_DIAG_SKV6ONLY => Self::SkV6Only(InetDiagSkV6Only::new(
                parse_u8(payload)
                    .context("invalid INET_DIAG_SKV6ONLY value")?,
            )),
            INET_DIAG_MARK => Self::Mark(
                parse_u32(payload).context("invalid INET_DIAG_MARK value")?,
            ),
            INET_DIAG_CLASS_ID => Self::ClassId(
                parse_u32(payload)
                    .context("invalid INET_DIAG_CLASS_ID value")?,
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
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = InetDiagAttributeValue::parse(buf)
            .context("failed to parse inet diagnostic attribute")?;
        Ok(Self { flags, value })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InetDiagAttribute, InetDiagAttributeValue,
        InetDiagSocketExtendedOptionFlags, InetDiagSocketOptionFlags,
        InetDiagSocketOptions, INET_DIAG_SOCKOPT,
    };
    use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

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

        let mut raw =
            [0x06, 0x00, 0x00, 0x00, expected_first, wire_second, 0, 0];
        raw[2..4].copy_from_slice(&INET_DIAG_SOCKOPT.to_ne_bytes());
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
}
