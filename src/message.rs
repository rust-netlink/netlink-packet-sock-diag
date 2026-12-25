// SPDX-License-Identifier: MIT

use std::{
    convert::TryFrom,
    hash::{Hash, Hasher},
};

use netlink_packet_core::{
    append_bytes, DecodeError, DefaultMessage, EmitWriter, Emitable,
    EncodeError, ErrorContext, IpProtocol, NetlinkDeserializable,
    NetlinkHeader, NetlinkMessagePayload, Parseable, ParseableParametrized,
    NLM_F_REQUEST,
};

use crate::{inet, netlink, unix};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;

const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;
const AF_UNIX: u8 = libc::AF_UNIX as u8;
const AF_NETLINK: u8 = libc::AF_NETLINK as u8;

/// Direction of a sock-diag netlink message.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum SockDiagDirection {
    /// A request sent by user space.
    Request,
    /// A reply sent by the kernel.
    #[default]
    Response,
}

/// Explicit context required to disambiguate sock-diag messages.
///
/// `SOCK_DIAG_BY_FAMILY` uses the same message type for requests and
/// responses, so the message type alone is not sufficient for decoding.
///
/// The structure in `INET_DIAG_INFO` depends on the transport protocol, which
/// most responses do not name. Nothing tells MPTCP from TCP, so dumps of MPTCP
/// sockets need [`SockDiagParseContext::with_protocol`].
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct SockDiagParseContext {
    /// Netlink message type (`nlmsg_type`).
    pub message_type: u16,
    /// Whether the payload is a request or response.
    pub direction: SockDiagDirection,
    /// Transport protocol of the sockets in an inet response, if known.
    ///
    /// See [`SockDiagParseContext::with_protocol`].
    pub protocol: Option<IpProtocol>,
}

impl SockDiagParseContext {
    /// Construct a context from a message type and explicit direction.
    pub const fn new(message_type: u16, direction: SockDiagDirection) -> Self {
        Self {
            message_type,
            direction,
            protocol: None,
        }
    }

    /// Set the transport protocol that the request asked for.
    ///
    /// `INET_DIAG_INFO` is decoded as [`SctpInfo`](inet::SctpInfo) for
    /// [`IpProtocol::Sctp`], as [`MptcpInfo`](inet::MptcpInfo) for
    /// [`IpProtocol::Mptcp`], and as [`TcpInfo`](inet::TcpInfo) for any other
    /// protocol. A response that names its protocol in `INET_DIAG_PROTOCOL`
    /// takes precedence over this value.
    ///
    /// When the protocol is not known either way, an
    /// [`InetResponse`](inet::InetResponse) with local or peer addresses is
    /// taken for SCTP, and any other for TCP. Only SCTP reports these
    /// addresses, and it always does.
    ///
    /// MPTCP does not fit into the request header, so for requests with an
    /// `INET_DIAG_REQ_PROTOCOL` attribute, pass the protocol of that attribute
    /// instead of [`InetRequest::protocol`](inet::InetRequest::protocol).
    pub const fn with_protocol(mut self, protocol: IpProtocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Construct a request context.
    pub const fn request(message_type: u16) -> Self {
        Self::new(message_type, SockDiagDirection::Request)
    }

    /// Construct a response context.
    pub const fn response(message_type: u16) -> Self {
        Self::new(message_type, SockDiagDirection::Response)
    }

    /// Derive the direction from netlink message flags.
    pub const fn from_flags(message_type: u16, flags: u16) -> Self {
        if flags & NLM_F_REQUEST != 0 {
            Self::request(message_type)
        } else {
            Self::response(message_type)
        }
    }

    /// Derive the context from a complete netlink header.
    pub fn from_header(header: &NetlinkHeader) -> Self {
        Self::from_flags(header.message_type, header.flags)
    }
}

impl Default for SockDiagParseContext {
    fn default() -> Self {
        Self::response(SOCK_DIAG_BY_FAMILY)
    }
}

// `IpProtocol` does not implement `Hash`.
impl Hash for SockDiagParseContext {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.message_type.hash(state);
        self.direction.hash(state);
        self.protocol.map(i32::from).hash(state);
    }
}

/// A decoded sock-diag message or an opaque family/message.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum SockDiagMessage {
    /// An INET or INET6 `SOCK_DIAG_BY_FAMILY` request.
    InetRequest(inet::InetRequest),
    /// An INET or INET6 `SOCK_DIAG_BY_FAMILY` response.
    InetResponse(Box<inet::InetResponse>),
    /// An `AF_UNIX` `SOCK_DIAG_BY_FAMILY` request.
    UnixRequest(unix::UnixRequest),
    /// An `AF_UNIX` `SOCK_DIAG_BY_FAMILY` response.
    UnixResponse(Box<unix::UnixResponse>),
    /// An `AF_NETLINK` `SOCK_DIAG_BY_FAMILY` request.
    NetlinkRequest(netlink::NetlinkRequest),
    /// An `AF_NETLINK` `SOCK_DIAG_BY_FAMILY` response.
    NetlinkResponse(Box<netlink::NetlinkResponse>),
    /// An address family or message type this crate does not decode.
    Other(DefaultMessage),
}

impl SockDiagMessage {
    /// Return whether this is an INET or INET6 request.
    pub fn is_inet_request(&self) -> bool {
        matches!(self, SockDiagMessage::InetRequest(_))
    }

    /// Return whether this is an INET or INET6 response.
    pub fn is_inet_response(&self) -> bool {
        matches!(self, SockDiagMessage::InetResponse(_))
    }

    /// Return whether this is an `AF_UNIX` request.
    pub fn is_unix_request(&self) -> bool {
        matches!(self, SockDiagMessage::UnixRequest(_))
    }

    /// Return whether this is an `AF_UNIX` response.
    pub fn is_unix_response(&self) -> bool {
        matches!(self, SockDiagMessage::UnixResponse(_))
    }

    /// Return whether this is an `AF_NETLINK` request.
    pub fn is_netlink_request(&self) -> bool {
        matches!(self, SockDiagMessage::NetlinkRequest(_))
    }

    /// Return whether this is an `AF_NETLINK` response.
    pub fn is_netlink_response(&self) -> bool {
        matches!(self, SockDiagMessage::NetlinkResponse(_))
    }

    /// Parse a `SOCK_DIAG_BY_FAMILY` request payload.
    pub fn parse_request(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_context(
            payload,
            SockDiagParseContext::request(SOCK_DIAG_BY_FAMILY),
        )
    }

    /// Parse a `SOCK_DIAG_BY_FAMILY` response payload.
    pub fn parse_response(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_context(
            payload,
            SockDiagParseContext::response(SOCK_DIAG_BY_FAMILY),
        )
    }

    /// Parse a sock-diag message while taking netlink header flags into
    /// account.
    ///
    /// `SOCK_DIAG_BY_FAMILY` uses the same message type for requests and
    /// responses. [`ParseableParametrized`] cannot see the header flags, so
    /// callers parsing complete netlink payloads should use this method.
    pub fn parse_with_flags(
        payload: &[u8],
        message_type: u16,
        flags: u16,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_context(
            payload,
            SockDiagParseContext::from_flags(message_type, flags),
        )
    }

    /// Parse a payload using an explicit message type, direction, and
    /// transport protocol.
    pub fn parse_with_context(
        payload: &[u8],
        context: SockDiagParseContext,
    ) -> Result<Self, DecodeError> {
        if context.message_type != SOCK_DIAG_BY_FAMILY {
            return Ok(SockDiagMessage::Other(DefaultMessage::new(
                context.message_type,
                payload.to_vec(),
            )));
        }

        if payload.len() < 2 {
            return Err(format!(
                "invalid buffer: length is {} but packets are at least 2 bytes",
                payload.len()
            )
            .into());
        }

        let family = payload[0];
        let message = match (context.direction, family) {
            (SockDiagDirection::Request, AF_INET)
            | (SockDiagDirection::Request, AF_INET6) => {
                let err = "invalid AF_INET or AF_INET6 request";
                SockDiagMessage::InetRequest(
                    inet::InetRequest::parse(payload).context(err)?,
                )
            }
            (SockDiagDirection::Request, AF_UNIX) => {
                let err = "invalid AF_UNIX request";
                SockDiagMessage::UnixRequest(
                    unix::UnixRequest::parse(payload).context(err)?,
                )
            }
            (SockDiagDirection::Response, AF_INET)
            | (SockDiagDirection::Response, AF_INET6) => {
                let err = "invalid AF_INET or AF_INET6 response";
                SockDiagMessage::InetResponse(Box::new(
                    inet::InetResponse::parse_with_param(payload, context)
                        .context(err)?,
                ))
            }
            (SockDiagDirection::Response, AF_UNIX) => {
                let err = "invalid AF_UNIX response";
                SockDiagMessage::UnixResponse(Box::new(
                    unix::UnixResponse::parse(payload).context(err)?,
                ))
            }
            (SockDiagDirection::Request, AF_NETLINK) => {
                let err = "invalid AF_NETLINK request";
                SockDiagMessage::NetlinkRequest(
                    netlink::NetlinkRequest::parse(payload).context(err)?,
                )
            }
            (SockDiagDirection::Response, AF_NETLINK) => {
                let err = "invalid AF_NETLINK response";
                SockDiagMessage::NetlinkResponse(Box::new(
                    netlink::NetlinkResponse::parse(payload).context(err)?,
                ))
            }
            (_, _) => {
                return Ok(SockDiagMessage::Other(DefaultMessage::new(
                    SOCK_DIAG_BY_FAMILY,
                    payload.to_vec(),
                )))
            }
        };
        Ok(message)
    }

    /// Return the netlink message type used to emit this message.
    pub fn message_type(&self) -> u16 {
        match self {
            SockDiagMessage::Other(message) => message.message_type(),
            _ => SOCK_DIAG_BY_FAMILY,
        }
    }
}

impl ParseableParametrized<[u8], SockDiagParseContext> for SockDiagMessage {
    fn parse_with_param(
        buf: &[u8],
        context: SockDiagParseContext,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_context(buf, context)
    }
}

impl Emitable for SockDiagMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use SockDiagMessage::*;

        match self {
            InetRequest(ref msg) => msg.emit_nested(out)?,
            InetResponse(ref msg) => msg.emit_nested(out)?,
            UnixRequest(ref msg) => msg.emit_nested(out)?,
            UnixResponse(ref msg) => msg.emit_nested(out)?,
            NetlinkRequest(ref msg) => msg.emit_nested(out)?,
            NetlinkResponse(ref msg) => msg.emit_nested(out)?,
            Other(ref msg) => msg.emit_nested(out)?,
        }
        Ok(())
    }
}

impl NetlinkMessagePayload for SockDiagMessage {
    fn message_type(&self) -> u16 {
        SockDiagMessage::message_type(self)
    }
}

impl NetlinkDeserializable for SockDiagMessage {
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        SockDiagMessage::parse_with_context(
            payload,
            SockDiagParseContext::from_header(header),
        )
    }
}

/// A typed `SOCK_DESTROY` request.
///
/// Linux currently registers destroy handlers for inet families only.
/// Known non-inet families and response messages are rejected, while an
/// unknown address family remains available through [`Self::Other`] for
/// lossless packet processing.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum SockDiagDestroy {
    /// Destroy the inet socket identified by this request.
    Inet(inet::InetRequest),
    /// The exact payload of a destroy request for an address family this
    /// crate does not specifically support.
    Other(Vec<u8>),
}

impl SockDiagDestroy {
    /// Construct an inet socket destroy request.
    pub const fn new(request: inet::InetRequest) -> Self {
        Self::Inet(request)
    }

    /// Convert an inet request into a destroy message.
    pub const fn inet(request: inet::InetRequest) -> Self {
        Self::new(request)
    }

    /// Return the inet request when this destroy message targets an inet
    /// family.
    pub const fn as_inet(&self) -> Option<&inet::InetRequest> {
        match self {
            Self::Inet(request) => Some(request),
            Self::Other(_) => None,
        }
    }

    /// Convert a decoded sock-diag message into a destroy request.
    ///
    /// Only request-direction inet messages and opaque `SOCK_DESTROY`
    /// messages are accepted.
    pub fn try_from_message(
        message: SockDiagMessage,
    ) -> Result<Self, DecodeError> {
        match message {
            SockDiagMessage::InetRequest(request) => Ok(Self::Inet(request)),
            SockDiagMessage::Other(message)
                if message.message_type() == SOCK_DESTROY =>
            {
                Ok(Self::Other(message.payload().to_vec()))
            }
            SockDiagMessage::Other(message) => Err(format!(
                "message type {} is not SOCK_DESTROY ({SOCK_DESTROY})",
                message.message_type()
            )
            .into()),
            SockDiagMessage::InetResponse(_) => {
                Err(DecodeError::from("SOCK_DESTROY cannot contain a response"))
            }
            SockDiagMessage::UnixRequest(_)
            | SockDiagMessage::UnixResponse(_) => Err(DecodeError::from(
                "SOCK_DESTROY handlers are not implemented for AF_UNIX",
            )),
            SockDiagMessage::NetlinkRequest(_)
            | SockDiagMessage::NetlinkResponse(_) => Err(DecodeError::from(
                "SOCK_DESTROY handlers are not implemented for AF_NETLINK",
            )),
        }
    }
}

impl TryFrom<SockDiagMessage> for SockDiagDestroy {
    type Error = DecodeError;

    fn try_from(message: SockDiagMessage) -> Result<Self, Self::Error> {
        Self::try_from_message(message)
    }
}

impl From<inet::InetRequest> for SockDiagDestroy {
    fn from(request: inet::InetRequest) -> Self {
        Self::new(request)
    }
}

impl Emitable for SockDiagDestroy {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Inet(request) => request.emit_nested(out),
            Self::Other(payload) => {
                append_bytes(out, payload);
                Ok(())
            }
        }
    }
}

impl NetlinkMessagePayload for SockDiagDestroy {
    fn message_type(&self) -> u16 {
        SOCK_DESTROY
    }
}

impl NetlinkDeserializable for SockDiagDestroy {
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        if header.message_type != SOCK_DESTROY {
            return Err(format!(
                "invalid SOCK_DESTROY message type {}",
                header.message_type
            )
            .into());
        }
        if header.flags & NLM_F_REQUEST == 0 {
            return Err(DecodeError::from(
                "SOCK_DESTROY payload must have NLM_F_REQUEST set",
            ));
        }

        match SockDiagMessage::parse_request(payload)? {
            SockDiagMessage::Other(message) => {
                Ok(Self::Other(message.payload().to_vec()))
            }
            message => Self::try_from_message(message),
        }
    }
}

#[cfg(all(test, not(target_endian = "big")))]
mod tests {
    use netlink_packet_core::{
        DefaultMessage, Emitable, NetlinkDeserializable, NetlinkHeader,
        NetlinkMessagePayload, NLM_F_DUMP, NLM_F_REQUEST,
    };

    use super::SockDiagMessage;
    use crate::{
        inet::InetRequest,
        netlink::{NetlinkRequest, NetlinkResponse},
        unix::UnixRequest,
        SockDiagDestroy,
    };

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const SOCK_DESTROY: u16 = 21;
    const AF_INET: u8 = libc::AF_INET as u8;
    const AF_PACKET: u8 = libc::AF_PACKET as u8;
    const AF_NETLINK: u8 = libc::AF_NETLINK as u8;
    const IPPROTO_TCP: u8 = 6;

    fn emit<T: Emitable>(value: &T) -> Vec<u8> {
        let mut buffer = Vec::new();
        value.emit(&mut buffer).unwrap();
        buffer
    }

    fn netlink_header(message_type: u16, flags: u16) -> NetlinkHeader {
        let mut header = NetlinkHeader::default();
        header.message_type = message_type;
        header.flags = flags;
        header
    }

    #[test]
    fn inet_request_uses_request_direction() {
        let payload = vec![
            0x02, 0x06, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00,
        ];
        let header =
            netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP);

        let parsed = SockDiagMessage::deserialize(&header, &payload).unwrap();
        assert!(matches!(
            parsed,
            SockDiagMessage::InetRequest(InetRequest { .. })
        ));
        assert_eq!(emit(&parsed), payload);
    }

    #[test]
    fn unix_request_uses_request_direction() {
        let payload = vec![
            0x01, 0x00, 0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x34, 0x12, 0x00,
            0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff,
        ];
        let header =
            netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP);

        let parsed = SockDiagMessage::deserialize(&header, &payload).unwrap();
        assert!(matches!(
            parsed,
            SockDiagMessage::UnixRequest(UnixRequest { .. })
        ));
        assert_eq!(emit(&parsed), payload);
    }

    #[test]
    fn destroy_message_deserializes_request_payload() {
        // nlmon capture on Linux 7.3.9 of a `SOCK_DESTROY` request for the
        // controlled loopback connection (netlink header removed).
        let payload = vec![
            0x02, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa8, 0xdf, 0xa8,
            0xde, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x13, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00,
        ];
        let header = netlink_header(SOCK_DESTROY, NLM_F_REQUEST);

        let parsed = SockDiagDestroy::deserialize(&header, &payload).unwrap();
        let request = parsed.as_inet().unwrap();
        assert_eq!(request.socket_id.source_port(), 43231);
        assert_eq!(request.socket_id.destination_port(), 43230);
        assert_eq!(
            request.socket_id.cookie().into_bytes(),
            [0x13, 0xd0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(emit(&parsed), payload);
    }

    #[test]
    fn destroy_rejects_responses_unix_and_arbitrary_message_types() {
        for message in [
            SockDiagMessage::InetResponse(Box::default()),
            SockDiagMessage::UnixRequest(UnixRequest::default()),
            SockDiagMessage::NetlinkRequest(NetlinkRequest::default()),
            SockDiagMessage::NetlinkResponse(Box::<NetlinkResponse>::default()),
            SockDiagMessage::Other(DefaultMessage::new(0xffff, Vec::new())),
        ] {
            assert!(SockDiagDestroy::try_from_message(message).is_err());
        }
    }

    #[test]
    fn netlink_request_and_response_use_family_dispatch() {
        let request_payload = [
            AF_NETLINK, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let request_header =
            netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP);
        let parsed =
            SockDiagMessage::deserialize(&request_header, &request_payload)
                .unwrap();
        assert!(parsed.is_netlink_request());
        assert_eq!(emit(&parsed), request_payload);

        let response = NetlinkResponse::default();
        let response_payload = emit(&response);
        let response_header = netlink_header(SOCK_DIAG_BY_FAMILY, 0);
        let parsed =
            SockDiagMessage::deserialize(&response_header, &response_payload)
                .unwrap();
        assert!(parsed.is_netlink_response());
        assert_eq!(emit(&parsed), response_payload);
    }

    #[test]
    fn destroy_rejects_headers_that_are_not_requests() {
        let payload = [AF_INET, IPPROTO_TCP];
        let wrong_type = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST);
        assert!(SockDiagDestroy::deserialize(&wrong_type, &payload).is_err());

        let response_flags = netlink_header(SOCK_DESTROY, 0);
        assert!(
            SockDiagDestroy::deserialize(&response_flags, &payload).is_err()
        );
    }

    #[test]
    fn destroy_preserves_unknown_address_family_opaque() {
        let payload = vec![AF_PACKET, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let header = netlink_header(SOCK_DESTROY, NLM_F_REQUEST);

        let parsed = SockDiagDestroy::deserialize(&header, &payload).unwrap();
        assert_eq!(parsed, SockDiagDestroy::Other(payload.clone()));
        assert_eq!(parsed.message_type(), SOCK_DESTROY);
        assert_eq!(emit(&parsed), payload);
    }

    #[test]
    fn unknown_message_type_round_trips_as_opaque() {
        let payload = vec![0xde, 0xad, 0xbe, 0xef];
        let header = netlink_header(0xffff, 0);

        let parsed = SockDiagMessage::deserialize(&header, &payload).unwrap();
        assert!(matches!(parsed, SockDiagMessage::Other(_)));
        assert_eq!(parsed.message_type(), 0xffff);
        assert_eq!(emit(&parsed), payload);
    }

    #[test]
    fn unknown_address_family_round_trips_as_opaque() {
        let payload = vec![AF_PACKET, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let header = netlink_header(SOCK_DIAG_BY_FAMILY, 0);

        let parsed = SockDiagMessage::deserialize(&header, &payload).unwrap();
        assert!(matches!(parsed, SockDiagMessage::Other(_)));
        assert_eq!(parsed.message_type(), SOCK_DIAG_BY_FAMILY);
        assert_eq!(emit(&parsed), payload);
    }
}
