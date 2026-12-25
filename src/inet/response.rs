// SPDX-License-Identifier: MIT

use std::{convert::TryFrom, mem::size_of, time::Duration};

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeErrorKind, ErrorContext,
    IpProtocol, NlasIterator, Parseable, ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    inet::{
        attributes::{
            has_sctp_addresses, has_sctp_peer_addresses, reported_protocol,
            InetDiagAddressList, InetDiagAttribute, InetDiagAttributeValue,
            InetDiagBbrInfo, InetDiagDctcpInfo, InetDiagMd5Signatures,
            InetDiagSkBpfStorages, InetDiagSocketOptions, InetDiagVegasInfo,
            InetUlpInfo, InetUlpMptcpInfo, InetUlpTlsInfo,
        },
        mptcp_info::MptcpInfo,
        sctp_info::{SctpAssociationState, SctpInfo},
        socket_id::SocketIdBuffer,
        SocketId,
    },
    types::{AddressFamily, SocketState},
    SockDiagParseContext,
};

use netlink_packet_core::{append_bytes, EncodeError};

const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;

/// The type of timer that is currently active for a TCP socket or an SCTP
/// association.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Timer {
    /// A retransmit timer.
    Retransmit {
        /// Time until the timer expires.
        expires: Duration,
        /// Retransmissions already attempted.
        retransmits: u8,
    },
    /// A keep-alive timer.
    KeepAlive {
        /// Time until the timer expires.
        expires: Duration,
        /// Keep-alive probes already sent.
        probes: u8,
    },
    /// A `TIME_WAIT` timer.
    TimeWait {
        /// Time until the timer expires.
        expires: Duration,
    },
    /// A zero window probe timer.
    Probe {
        /// Time until the timer expires.
        expires: Duration,
        /// Zero-window probes already sent.
        probes: u8,
    },
    /// A delayed acknowledgement timer.
    DelayAck {
        /// Time until the timer expires.
        expires: Duration,
    },
    /// The retransmission timer (T3-rtx) for the primary path of an SCTP
    /// association.
    SctpRetransmit {
        /// Time until the timer expires.
        expires: Duration,
        /// DATA chunks retransmitted so far because of an expired timer, on
        /// any path. Only the low byte of this number is reported.
        retransmitted_chunks: u8,
    },
    /// A timer value not yet known to this crate.
    Other {
        /// Raw `idiag_timer` value.
        code: u8,
        /// Time until the timer expires.
        expires: Duration,
        /// Raw `idiag_retrans` value.
        retransmits: u8,
    },
}

impl Default for Timer {
    fn default() -> Self {
        Self::Other {
            code: 0,
            expires: Duration::ZERO,
            retransmits: 0,
        }
    }
}

const INET_RESPONSE_HEADER_LEN: usize = size_of::<InetResponseBuffer>();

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
pub(crate) struct InetResponseBuffer {
    family: u8,
    state: u8,
    timer: u8,
    retransmits: u8,
    socket_id: [u8; size_of::<SocketIdBuffer>()],
    expires: u32,
    recv_queue: u32,
    send_queue: u32,
    uid: u32,
    inode: u32,
}

/// The response to a query for IPv4 or IPv6 sockets
///
/// Only the attributes tell whether a response is about an SCTP association,
/// whose state and timer are numbered differently. Parse the whole
/// [`InetResponse`] to get them right, not just the header.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetResponseHeader {
    /// The socket state, or the state of the SCTP association.
    pub state: SocketState,

    /// For TCP sockets and SCTP associations, this field describes the type
    /// of timer that is currently active.
    pub timer: Option<Timer>,

    /// The socket ID object.
    pub socket_id: SocketId,

    /// For listening sockets: the number of pending connections. For
    /// other sockets: the amount of data in the incoming queue.
    pub recv_queue: u32,

    /// For listening sockets: the backlog length. For other sockets:
    /// the amount of data queued for sending.
    pub send_queue: u32,

    /// Socket owner UID.
    pub uid: u32,

    /// Socket inode number.
    pub inode: u32,
}

impl InetResponseHeader {
    /// Construct a header for `socket_id` with zeroed counters.
    pub fn new(socket_id: SocketId) -> Self {
        Self {
            state: SocketState::default(),
            timer: None,
            socket_id,
            recv_queue: 0,
            send_queue: 0,
            uid: 0,
            inode: 0,
        }
    }

    /// Return the address family encoded by
    /// [`InetResponseHeader::socket_id`].
    pub const fn family(&self) -> AddressFamily {
        self.socket_id.family()
    }

    /// Set the socket state.
    pub fn with_state(mut self, state: SocketState) -> Self {
        self.state = state;
        self
    }

    /// Set the active timer, or clear it with `None`.
    pub fn with_timer(mut self, timer: Option<Timer>) -> Self {
        self.timer = timer;
        self
    }

    /// Set the receive-queue value.
    pub fn with_recv_queue(mut self, recv_queue: u32) -> Self {
        self.recv_queue = recv_queue;
        self
    }

    /// Set the send-queue value.
    pub fn with_send_queue(mut self, send_queue: u32) -> Self {
        self.send_queue = send_queue;
        self
    }

    /// Set the socket owner UID.
    pub fn with_uid(mut self, uid: u32) -> Self {
        self.uid = uid;
        self
    }

    /// Set the socket inode.
    pub fn with_inode(mut self, inode: u32) -> Self {
        self.inode = inode;
        self
    }
}

impl Default for InetResponseHeader {
    fn default() -> Self {
        Self::new(SocketId::v4_dump())
    }
}

impl InetResponseHeader {
    fn parse_with_numbering(
        payload: &[u8],
        is_sctp_association: bool,
    ) -> Result<Self, DecodeError> {
        let (raw, _) =
            InetResponseBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    INET_RESPONSE_HEADER_LEN,
                )
            })?;

        let family = AddressFamily::from(raw.family);
        if family != AddressFamily::Inet && family != AddressFamily::Inet6 {
            return Err(format!(
                "unsupported inet address family {family}: expected AF_INET \
                 ({AF_INET}) or AF_INET6 ({AF_INET6})"
            )
            .into());
        }

        let err = "invalid socket_id value";
        let socket_id =
            SocketId::parse_with_param(raw.socket_id.as_bytes(), raw.family)
                .context(err)?;

        let timer = match (is_sctp_association, raw.timer) {
            (_, 0) if raw.expires == 0 && raw.retransmits == 0 => None,
            (false, 1) => Some(Timer::Retransmit {
                expires: Duration::from_millis(raw.expires as u64),
                retransmits: raw.retransmits,
            }),
            (false, 2) => Some(Timer::KeepAlive {
                expires: Duration::from_millis(raw.expires as u64),
                probes: raw.retransmits,
            }),
            (false, 3) if raw.retransmits == 0 => Some(Timer::TimeWait {
                expires: Duration::from_millis(raw.expires as u64),
            }),
            (false, 4) => Some(Timer::Probe {
                expires: Duration::from_millis(raw.expires as u64),
                probes: raw.retransmits,
            }),
            (false, 5) if raw.retransmits == 0 => Some(Timer::DelayAck {
                expires: Duration::from_millis(raw.expires as u64),
            }),
            (true, 4) => Some(Timer::SctpRetransmit {
                expires: Duration::from_millis(raw.expires as u64),
                retransmitted_chunks: raw.retransmits,
            }),
            (_, code) => Some(Timer::Other {
                code,
                expires: Duration::from_millis(raw.expires as u64),
                retransmits: raw.retransmits,
            }),
        };

        let state = if is_sctp_association {
            SocketState::SctpAssociation(SctpAssociationState::from_u32(
                raw.state.into(),
            ))
        } else {
            SocketState::from(raw.state)
        };

        Ok(Self {
            state,
            timer,
            socket_id,
            recv_queue: raw.recv_queue,
            send_queue: raw.send_queue,
            uid: raw.uid,
            inode: raw.inode,
        })
    }
}

impl Parseable<[u8]> for InetResponseHeader {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_numbering(payload, false)
    }
}

impl TryFrom<&InetResponseHeader> for InetResponseBuffer {
    type Error = EncodeError;

    fn try_from(header: &InetResponseHeader) -> Result<Self, Self::Error> {
        let encode_expires = |expires: Duration| -> Result<u32, EncodeError> {
            let millis = expires.as_millis();
            u32::try_from(millis).map_err(|_| {
                EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    format!(
                        "inet timer expiration does not fit in u32 milliseconds: {millis}"
                    ),
                )
            })
        };

        let (timer, expires, retransmits) = match header.timer.as_ref() {
            Some(Timer::Retransmit {
                expires,
                retransmits,
            }) => (1, encode_expires(*expires)?, *retransmits),
            Some(Timer::KeepAlive { expires, probes }) => {
                (2, encode_expires(*expires)?, *probes)
            }
            Some(Timer::TimeWait { expires }) => {
                (3, encode_expires(*expires)?, 0)
            }
            Some(Timer::Probe { expires, probes }) => {
                (4, encode_expires(*expires)?, *probes)
            }
            Some(Timer::DelayAck { expires }) => {
                (5, encode_expires(*expires)?, 0)
            }
            Some(Timer::SctpRetransmit {
                expires,
                retransmitted_chunks,
            }) => (4, encode_expires(*expires)?, *retransmitted_chunks),
            Some(Timer::Other {
                code,
                expires,
                retransmits,
            }) => (*code, encode_expires(*expires)?, *retransmits),
            None => (0, 0, 0),
        };

        let state = match header.state {
            SocketState::SctpAssociation(state) => {
                let state = state.as_u32();
                u8::try_from(state).map_err(|_| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "SCTP association state does not fit in u8: {state}"
                        ),
                    )
                })?
            }
            state => state.into(),
        };

        let mut socket_id = [0u8; size_of::<SocketIdBuffer>()];
        socket_id.copy_from_slice(
            SocketIdBuffer::from(&header.socket_id).as_bytes(),
        );
        Ok(Self {
            family: header.family().into(),
            state,
            timer,
            retransmits,
            socket_id,
            expires,
            recv_queue: header.recv_queue,
            send_queue: header.send_queue,
            uid: header.uid,
            inode: header.inode,
        })
    }
}

impl Emitable for InetResponseHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = InetResponseBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// A decoded INET or INET6 sock-diag response.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetResponse {
    /// Fixed response header.
    pub header: InetResponseHeader,
    /// Attributes decoded according to the response attribute type space.
    pub attributes: Vec<InetDiagAttribute>,
}

impl InetResponse {
    /// Construct a response with no attributes.
    pub fn new(header: InetResponseHeader) -> Self {
        Self {
            header,
            attributes: Vec::new(),
        }
    }

    /// Replace the response attributes.
    pub fn with_attributes(
        mut self,
        attributes: Vec<InetDiagAttribute>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// Append one response attribute.
    pub fn push_attribute(mut self, attribute: InetDiagAttribute) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Return the decoded ULP information attribute.
    pub fn ulp_info(&self) -> Option<&InetUlpInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::UlpInfo(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded TLS information nested inside `INET_DIAG_ULP_INFO`.
    pub fn ulp_tls_info(&self) -> Option<&InetUlpTlsInfo> {
        self.ulp_info().and_then(InetUlpInfo::tls)
    }

    /// Return decoded MPTCP information nested inside `INET_DIAG_ULP_INFO`.
    pub fn ulp_mptcp_info(&self) -> Option<&InetUlpMptcpInfo> {
        self.ulp_info().and_then(InetUlpInfo::mptcp)
    }

    /// Return decoded SCTP information.
    ///
    /// See [`SockDiagParseContext::with_protocol`] for when it is available.
    pub fn sctp_info(&self) -> Option<&SctpInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::SctpInfo(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded MPTCP information.
    ///
    /// See [`SockDiagParseContext::with_protocol`] for when it is available.
    /// The TCP subflows of an MPTCP socket report
    /// [`InetResponse::ulp_mptcp_info`] instead.
    pub fn mptcp_info(&self) -> Option<&MptcpInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::MptcpInfo(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded Vegas congestion-control information.
    pub fn vegas_info(&self) -> Option<&InetDiagVegasInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::VegasInfo(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded DCTCP congestion-control information.
    pub fn dctcp_info(&self) -> Option<&InetDiagDctcpInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::DctcpInfo(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded BBR congestion-control information.
    pub fn bbr_info(&self) -> Option<&InetDiagBbrInfo> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::BbrInfo(info) = &attribute.value {
                Some(info)
            } else {
                None
            }
        })
    }

    /// Return decoded local SCTP socket addresses.
    pub fn local_addresses(&self) -> Option<&InetDiagAddressList> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::LocalAddresses(addresses) =
                &attribute.value
            {
                Some(addresses)
            } else {
                None
            }
        })
    }

    /// Return decoded peer SCTP socket addresses.
    pub fn peer_addresses(&self) -> Option<&InetDiagAddressList> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::PeerAddresses(addresses) =
                &attribute.value
            {
                Some(addresses)
            } else {
                None
            }
        })
    }

    /// Return decoded TCP MD5 signature entries.
    pub fn md5_signatures(&self) -> Option<&InetDiagMd5Signatures> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::Md5Signatures(signatures) =
                &attribute.value
            {
                Some(signatures)
            } else {
                None
            }
        })
    }

    /// Return the decoded socket-local BPF storage attributes.
    pub fn sk_bpf_storages(&self) -> Option<&InetDiagSkBpfStorages> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::SkBpfStorages(storages) =
                &attribute.value
            {
                Some(storages)
            } else {
                None
            }
        })
    }

    /// Return the socket owner's cgroup v2 ID.
    pub fn cgroup_id(&self) -> Option<u64> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::CgroupId(cgroup_id) =
                &attribute.value
            {
                Some(*cgroup_id)
            } else {
                None
            }
        })
    }

    /// Return the decoded packed socket options.
    pub fn socket_options(&self) -> Option<&InetDiagSocketOptions> {
        self.attributes.iter().find_map(|attribute| {
            if let InetDiagAttributeValue::SocketOptions(options) =
                &attribute.value
            {
                Some(options)
            } else {
                None
            }
        })
    }
}

impl Default for InetResponse {
    fn default() -> Self {
        Self::new(InetResponseHeader::default())
    }
}

impl Parseable<[u8]> for InetResponse {
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_param(payload, SockDiagParseContext::default())
    }
}

/// Only [`SockDiagParseContext::protocol`] is used.
impl ParseableParametrized<[u8], SockDiagParseContext> for InetResponse {
    fn parse_with_param(
        payload: &[u8],
        mut context: SockDiagParseContext,
    ) -> Result<Self, DecodeError> {
        if payload.len() < INET_RESPONSE_HEADER_LEN {
            return Err(DecodeError::buffer_too_small(
                payload.len(),
                INET_RESPONSE_HEADER_LEN,
            ));
        }

        let nlas = NlasIterator::new(&payload[INET_RESPONSE_HEADER_LEN..])?;
        context.protocol = reported_protocol(nlas)
            .or(context.protocol)
            .or_else(|| has_sctp_addresses(nlas).then_some(IpProtocol::Sctp));
        let is_sctp_association = context.protocol == Some(IpProtocol::Sctp)
            && has_sctp_peer_addresses(nlas);
        let header = InetResponseHeader::parse_with_numbering(
            &payload[..INET_RESPONSE_HEADER_LEN],
            is_sctp_association,
        )
        .context("failed to parse inet response header")?;
        let mut attributes = Vec::new();
        for nla_buf in nlas {
            attributes.push(
                InetDiagAttribute::parse_with_param(&nla_buf, context)
                    .context("failed to parse inet response attributes")?,
            );
        }
        Ok(InetResponse { header, attributes })
    }
}

impl Emitable for InetResponse {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}
