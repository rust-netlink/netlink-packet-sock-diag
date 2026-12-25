// SPDX-License-Identifier: MIT

use std::{net::Ipv4Addr, time::Duration};

use lazy_static::lazy_static;
use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
};

use crate::{
    inet::{
        ExtensionFlags, InetDiagAttribute, InetDiagAttributeValue,
        InetDiagSkBpfStorage, InetDiagSkBpfStorageAttributeValue,
        InetDiagSkBpfStorageEntry, InetDiagSkBpfStorageEntryValue,
        InetDiagSkBpfStorages, InetRequest, InetResponse, InetResponseHeader,
        InetSkBpfStorageValue, InetTlsCipher, InetTlsConfig, InetTlsVersion,
        InetUlpInfo, InetUlpInfoAttribute, InetUlpInfoAttributeValue,
        IpProtocol, MemInfo, MptcpSubflowFlags, RawProtocol,
        SctpAssociationState, ShutdownFlags, SocketCookie, SocketId,
        SocketIdV4, SocketIdV6, SocketState, StateFlags, TcpCongestionState,
        TcpInfo, TcpInfoOptions, Timer,
    },
    AddressFamily, NlaFlags,
};

const TCP_TIME_WAIT: u8 = 6;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_SHUTDOWN: u16 = 8;
const TCP_INFO_BASE_LEN: usize = 104;
const TCP_INFO_HISTORICAL_LEN: usize = 232;
const TCP_INFO_CURRENT_LEN: usize = 280;

lazy_static! {
    static ref REQ_UDP: InetRequest = InetRequest {
        protocol: IpProtocol::Udp,
        extensions: ExtensionFlags::empty(),
        states: StateFlags::ESTABLISHED,
        raw_protocol: RawProtocol::NONE,
        socket_id: SocketId::v4_dump(),
        attributes: Vec::new(),
    };
}

#[rustfmt::skip]
static REQ_UDP_BUF: [u8; 56] = [
    0x02, // family (AF_INET)
    0x11, // protocol (IPPROTO_UDP)
    0x00, // extensions
    0x00, // padding
    0x02, 0x00, 0x00, 0x00, // states

    // socket id
    0x00, 0x00, // source port
    0x00, 0x00, // destination port
    // source address
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // destination address
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, // interface id
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie
];

#[test]
fn parse_udp_req() {
    let parsed = InetRequest::parse(&REQ_UDP_BUF[..]).unwrap();
    assert_eq!(parsed, *REQ_UDP);
    assert_eq!(parsed.family(), AddressFamily::Inet);
}

#[test]
fn emit_udp_req() {
    let mut buf = Vec::new();
    REQ_UDP.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &REQ_UDP_BUF[..]);
}

#[test]
fn parse_udp_req_preserves_unknown_state_bits() {
    let mut payload = REQ_UDP_BUF;
    payload[4..8].copy_from_slice(&0x3fff_u32.to_ne_bytes());

    let parsed = InetRequest::parse(&payload[..]).unwrap();
    assert_eq!(parsed.states.bits(), 0x3fff);

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &payload[..]);
}

lazy_static! {
    static ref RESP_TCP: InetResponse = InetResponse {
        header: InetResponseHeader {
            state: SocketState::Established,
            timer: Some(Timer::KeepAlive {
                expires: Duration::from_millis(0x0000_6080),
                probes: 0,
            }),
            recv_queue: 0,
            send_queue: 0,
            uid: 1000,
            inode: 0x0029_daa8,
            socket_id: SocketId::V4(SocketIdV4 {
                source_port: 60180,
                destination_port: 443,
                source_address: Ipv4Addr::new(192, 168, 178, 60),
                destination_address: Ipv4Addr::new(172, 217, 23, 131),
                interface_id: 0,
                cookie: SocketCookie::new([
                    0x52, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ]),
            }),
        },
        attributes: vec![InetDiagAttributeValue::Shutdown(
            ShutdownFlags::empty()
        )
        .into()],
    };
}

#[rustfmt::skip]
static RESP_TCP_BUF: [u8; 80] = [
    0x02, // family (AF_INET)
    0x01, // state (ESTABLISHED)
    0x02, // timer
    0x00, // retransmits

    // socket id
    0xeb, 0x14, // source port (60180)
    0x01, 0xbb, // destination port (443)
    // source ip (192.168.178.60)
    0xc0, 0xa8, 0xb2, 0x3c, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // destination ip (172.217.23.131)
    0xac, 0xd9, 0x17, 0x83, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, // interface id
    0x52, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie

    0x80, 0x60, 0x00, 0x00, // expires
    0x00, 0x00, 0x00, 0x00, // receive queue
    0x00, 0x00, 0x00, 0x00, // send queue
    0xe8, 0x03, 0x00, 0x00, // uid
    0xa8, 0xda, 0x29, 0x00, // inode

    // attributes
    0x05, 0x00, // length = 5
    0x08, 0x00, // type = 8
    0x00, // value (0)
    0x00, 0x00, 0x00
];

#[test]
fn parse_tcp_resp() {
    let parsed = InetResponse::parse(&RESP_TCP_BUF[..]).unwrap();
    assert_eq!(parsed, *RESP_TCP);
    assert_eq!(parsed.header.family(), AddressFamily::Inet);
}

#[test]
fn emit_tcp_resp() {
    let mut buf = Vec::new();
    RESP_TCP.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &RESP_TCP_BUF[..]);
}

#[test]
fn parse_timewait_timer_preserves_expiration() {
    let mut payload = RESP_TCP_BUF;
    payload[1] = TCP_TIME_WAIT;
    payload[2] = 3;
    payload[52..56].copy_from_slice(&0x0000_c010_u32.to_ne_bytes());

    let parsed = InetResponse::parse(&payload[..]).unwrap();
    assert_eq!(
        parsed.header.timer,
        Some(Timer::TimeWait {
            expires: Duration::from_millis(0x0000_c010),
        })
    );

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &payload[..]);
}

#[test]
fn parse_unknown_timer_round_trips_unchanged() {
    let mut payload = RESP_TCP_BUF;
    payload[2] = 0x7f;
    payload[3] = 0x09;

    let parsed = InetResponse::parse(&payload[..]).unwrap();
    assert_eq!(
        parsed.header.timer,
        Some(Timer::Other {
            code: 0x7f,
            expires: Duration::from_millis(0x0000_6080),
            retransmits: 0x09,
        })
    );

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &payload[..]);
}

#[test]
fn emit_rejects_timer_duration_overflow() {
    let mut response = (*RESP_TCP).clone();
    response.header.timer = Some(Timer::KeepAlive {
        expires: Duration::from_millis(u32::MAX as u64 + 1),
        probes: 0,
    });

    let mut buf = Vec::new();
    assert!(response.emit(&mut buf).is_err());
}

#[test]
fn emit_rejects_sctp_association_state_overflow() {
    let mut response = (*RESP_TCP).clone();
    response.header.state =
        SocketState::SctpAssociation(SctpAssociationState::Other(256));

    let mut buf = Vec::new();
    assert!(response.emit(&mut buf).is_err());
}

#[test]
fn unknown_socket_state_round_trips() {
    let mut payload = RESP_TCP_BUF;
    payload[1] = 0x7f;

    let parsed = InetResponse::parse(&payload[..]).unwrap();
    assert_eq!(parsed.header.state, SocketState::Other(0x7f));

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &payload[..]);
}

#[test]
fn fixed_header_rejects_protocol_that_does_not_fit_in_u8() {
    let mut request = (*REQ_UDP).clone();
    request.protocol = IpProtocol::Mptcp;

    let mut buf = Vec::new();
    assert!(request.emit(&mut buf).is_err());
}

#[test]
fn socket_id_constructors_make_cookie_roles_explicit() {
    assert_eq!(SocketId::v4_dump().cookie(), SocketCookie::ZERO);
    assert_eq!(SocketId::v6_dump().cookie(), SocketCookie::ZERO);
    assert!(SocketId::v4_exact(SocketIdV4::no_cookie())
        .cookie()
        .is_no_cookie());
    assert!(SocketId::v6_exact(SocketIdV6::no_cookie())
        .cookie()
        .is_no_cookie());

    let captured_cookie = SocketCookie::new([1, 2, 3, 4, 5, 6, 7, 8]);
    let exact = SocketId::v6_exact(SocketIdV6::exact(
        1234,
        4321,
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
        7,
        captured_cookie,
    ));
    assert_eq!(exact.family(), AddressFamily::Inet6);
    assert_eq!(exact.cookie(), captured_cookie);
    assert_eq!(exact.interface_id(), 7);
    assert_eq!(
        SocketId::v4_exact(SocketIdV4::dump().with_interface_id(9))
            .interface_id(),
        9
    );
}

fn assert_nla_flag_round_trip(kind: u16, value: &[u8]) -> InetDiagAttribute {
    let flags = NlaFlags::NESTED | NlaFlags::NET_BYTE_ORDER;
    let type_word = kind | flags.bits();
    let total_len = (4 + value.len() + 3) & !3;
    let mut raw = vec![0u8; total_len];
    raw[..2].copy_from_slice(&(4u16 + value.len() as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&type_word.to_ne_bytes());
    raw[4..4 + value.len()].copy_from_slice(value);

    let buffer = NlaBuffer::new(&raw).unwrap();
    let attribute = InetDiagAttribute::parse(&buffer).unwrap();
    assert_eq!(attribute.flags, flags);
    assert_eq!(attribute.kind(), type_word);

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
    attribute
}

#[test]
fn known_and_unknown_attributes_preserve_nla_flags() {
    let known = assert_nla_flag_round_trip(INET_DIAG_SHUTDOWN, &[0]);
    assert_eq!(
        known.value,
        InetDiagAttributeValue::Shutdown(ShutdownFlags::empty())
    );

    let unknown = assert_nla_flag_round_trip(0x1234, &[1, 2, 3]);
    assert!(matches!(unknown.value, InetDiagAttributeValue::Other(_)));
    assert_eq!(unknown.kind(), 0x1234 | NLA_F_NESTED | NLA_F_NET_BYTEORDER);
}

#[test]
fn request_header_and_response_builders_cover_default_construction() {
    let request = InetRequest::new(SocketId::v6_dump())
        .with_protocol(IpProtocol::Udp)
        .with_extensions(ExtensionFlags::INFO | ExtensionFlags::SKMEMINFO)
        .with_states(StateFlags::LISTEN | StateFlags::ESTABLISHED)
        .with_raw_protocol(RawProtocol::new(1));
    assert_eq!(request.family(), AddressFamily::Inet6);
    assert_eq!(request.protocol, IpProtocol::Udp);
    assert_eq!(request.raw_protocol, RawProtocol::new(1));
    assert!(request.states.contains(StateFlags::LISTEN));

    let header = InetResponseHeader::new(SocketId::v4_dump())
        .with_state(SocketState::Established)
        .with_timer(Some(Timer::default()))
        .with_recv_queue(1)
        .with_send_queue(2)
        .with_uid(1000)
        .with_inode(3);
    assert_eq!(header.state, SocketState::Established);
    assert_eq!(header.recv_queue, 1);

    let response = InetResponse::new(header).push_attribute(
        InetDiagAttributeValue::Shutdown(ShutdownFlags::empty()).into(),
    );
    assert_eq!(response.attributes.len(), 1);
}

// `INET_DIAG_SKMEMINFO` attribute extracted from a Linux 7.3.9 `nlmon`
// capture of `ss -4 -tanime --cgroup --inet-sockopt`.
const SKMEMINFO_NLA_CAPTURE: &[u8] = &[
    0x28, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

#[test]
fn skmeminfo_current_capture_and_legacy_prefixes_round_trip() {
    let buffer = NlaBuffer::new(SKMEMINFO_NLA_CAPTURE).unwrap();
    let attribute = InetDiagAttribute::parse(&buffer).unwrap();
    let InetDiagAttributeValue::MemInfo(mem_info) = &attribute.value else {
        panic!("expected SKMEMINFO");
    };
    assert_eq!(mem_info.receive_queue, 0);
    assert_eq!(mem_info.receive_queue_max, 131_072);
    assert_eq!(mem_info.bottom_send_queues, 0);
    assert_eq!(mem_info.send_queue_max, 16_384);
    assert_eq!(mem_info.backlog_queue_length, Some(0));
    assert_eq!(mem_info.drops, Some(0));

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, SKMEMINFO_NLA_CAPTURE);

    for (words, backlog, drops) in [(7, None, None), (8, Some(0), None)] {
        let payload_len = words * 4;
        let mut legacy = SKMEMINFO_NLA_CAPTURE[..4 + payload_len].to_vec();
        legacy[..2].copy_from_slice(&((4 + payload_len) as u16).to_ne_bytes());

        let buffer = NlaBuffer::new(&legacy).unwrap();
        let parsed = InetDiagAttribute::parse(&buffer).unwrap();
        let InetDiagAttributeValue::MemInfo(mem_info) = &parsed.value else {
            panic!("expected legacy SKMEMINFO");
        };
        assert_eq!(mem_info.backlog_queue_length, backlog);
        assert_eq!(mem_info.drops, drops);

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, legacy);
    }
}

#[test]
fn skmeminfo_rejects_partial_optional_word_combinations() {
    for len in [0, 24, 30, 40] {
        assert!(MemInfo::parse(&vec![0; len]).is_err());
    }

    let invalid = MemInfo::default().with_drops(3);
    let mut emitted = Vec::new();
    assert!(invalid.emit(&mut emitted).is_err());

    let valid = MemInfo::default()
        .with_backlog_queue_length(2)
        .with_drops(3);
    let mut emitted = Vec::new();
    valid.emit(&mut emitted).unwrap();
    assert_eq!(MemInfo::parse(&emitted).unwrap(), valid);
}

// `INET_DIAG_INFO` payload extracted from a Linux 7.3.9 `nlmon` capture of
// `ss -4 -tani` for an established `espintcp` socket.
#[rustfmt::skip]
const TCP_INFO_CURRENT_CAPTURE: [u8; 280] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0xaa, 0x01, 0x28, 0x11, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x18, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb1, 0x03, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xb1, 0x03, 0x00, 0x00, 0xb1, 0x03, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00, 0xcb, 0xff, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0x0a, 0x00, 0x00, 0x00,
    0xcb, 0xff, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xcb, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x8a, 0xa2, 0x28, 0xb0,
    0x09, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x24, 0x49, 0x82, 0x8b, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn tcp_info_nla(payload: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 + payload.len());
    raw.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    raw.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
    raw.extend_from_slice(payload);
    raw
}

#[test]
fn current_tcp_info_capture_decodes_full_uapi_layout() {
    let raw = tcp_info_nla(&TCP_INFO_CURRENT_CAPTURE);
    let buffer = NlaBuffer::new(&raw).unwrap();
    let attribute = InetDiagAttribute::parse(&buffer).unwrap();
    let InetDiagAttributeValue::TcpInfo(info) = &attribute.value else {
        panic!("expected INET_DIAG_INFO");
    };

    assert_eq!(info.state, SocketState::Established);
    assert_eq!(info.ca_state, TcpCongestionState::Open);
    assert_eq!(
        info.options,
        TcpInfoOptions::TIMESTAMPS
            | TcpInfoOptions::SACK
            | TcpInfoOptions::WSCALE
    );
    assert_eq!(info.wscale.send(), 10);
    assert_eq!(info.wscale.receive(), 10);
    assert!(info.delivery_rate_flags.app_limited());
    assert_eq!(info.rto, 201_000);
    assert_eq!(info.snd_mss, 32_768);
    assert_eq!(info.rcv_mss, 536);
    assert_eq!(info.min_rtt, 14);
    assert_eq!(info.pacing_rate, 41_610_158_730);
    assert_eq!(info.max_pacing_rate, u64::MAX);
    assert_eq!(info.delivery_rate, 2_340_571_428);
    assert_eq!(info.snd_wnd, 65_536);
    assert_eq!(info.rcv_wnd, 65_536);
    assert!(info.remains.is_empty());

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// `INET_DIAG_INFO` payload from a Linux 7.3.9 `nlmon` capture of
// `ss -4 -tani` for the server side of a controlled loopback connection.
// The server used a 1 KiB `SO_RCVBUF` and the client used 4 MiB, producing
// asymmetric window scales (`wscale:7,0`) in the kernel's response.
#[cfg(not(target_endian = "big"))]
#[rustfmt::skip]
const TCP_INFO_ASYMMETRIC_WSCALE_CAPTURE: [u8; 280] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x07, 0x01, 0x40, 0x0d, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xcb, 0xff, 0x00, 0x00, 0x18, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00, 0x80, 0x04, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00,
    0x11, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0x0a, 0x00, 0x00, 0x00,
    0xcb, 0xff, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x80, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb6, 0x72, 0x56, 0xb6,
    0x08, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xf6, 0x3f, 0x00, 0x80, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

#[cfg(not(target_endian = "big"))]
#[test]
fn captured_tcp_info_asymmetric_window_scales_preserve_wire_bytes() {
    let info = TcpInfo::parse(&TCP_INFO_ASYMMETRIC_WSCALE_CAPTURE).unwrap();
    assert_eq!(info.wscale.as_wire(), 0x07);
    assert_eq!(info.wscale.send(), 7);
    assert_eq!(info.wscale.receive(), 0);

    let mut emitted = Vec::new();
    info.emit(&mut emitted).unwrap();
    assert_eq!(emitted, TCP_INFO_ASYMMETRIC_WSCALE_CAPTURE);
}

#[test]
fn legacy_tcp_info_sizes_zero_fill_missing_fields_on_emit() {
    for legacy_len in [TCP_INFO_BASE_LEN, TCP_INFO_HISTORICAL_LEN] {
        let chunk = &TCP_INFO_CURRENT_CAPTURE[..legacy_len];
        let info = TcpInfo::parse(chunk).unwrap();
        assert!(info.remains.is_empty());
        if legacy_len == TCP_INFO_BASE_LEN {
            assert_eq!(info.min_rtt, 0);
            assert_eq!(info.snd_wnd, 0);
        } else {
            assert_eq!(info.min_rtt, 14);
            assert_eq!(info.snd_wnd, 65_536);
        }
        assert_eq!(info.rcv_wnd, 0);

        let mut emitted = Vec::new();
        info.emit(&mut emitted).unwrap();
        assert_eq!(emitted.len(), TCP_INFO_CURRENT_LEN);
        assert_eq!(&emitted[..legacy_len], chunk);
        assert!(emitted[legacy_len..].iter().all(|byte| *byte == 0));
    }
}

#[test]
fn tcp_info_retains_future_trailing_bytes() {
    let mut extended = TCP_INFO_CURRENT_CAPTURE.to_vec();
    extended.extend_from_slice(&[0xd1, 0xd2, 0xd3]);

    let info = TcpInfo::parse(&extended).unwrap();
    assert_eq!(info.remains, [0xd1, 0xd2, 0xd3]);

    let mut emitted = Vec::new();
    info.emit(&mut emitted).unwrap();
    assert_eq!(emitted, extended);
}

// `INET_DIAG_ULP_INFO` attribute extracted from a Linux 7.3.9 `nlmon`
// capture of `ss -4 -tani` for an `espintcp` socket.
const ULP_INFO_NLA_CAPTURE: &[u8] = &[
    0x14, 0x00, 0x13, 0x00, 0x0d, 0x00, 0x01, 0x00, 0x65, 0x73, 0x70, 0x69,
    0x6e, 0x74, 0x63, 0x70, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn ulp_info_from_nlmon_capture_round_trips() {
    let buffer = NlaBuffer::new(ULP_INFO_NLA_CAPTURE).unwrap();
    let attribute = InetDiagAttribute::parse(&buffer).unwrap();
    let InetDiagAttributeValue::UlpInfo(info) = &attribute.value else {
        panic!("expected ULP info");
    };
    assert_eq!(info.name(), Some("espintcp"));

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, ULP_INFO_NLA_CAPTURE);
}

// Linux 7.3.9 `nlmon` captures of nested TLS and MPTCP ULP attributes.
const ULP_INFO_TLS_CAPTURE: &[u8] = &[
    0x38, 0x00, 0x13, 0x00, 0x08, 0x00, 0x01, 0x00, 0x74, 0x6c, 0x73, 0x00,
    0x2c, 0x00, 0x02, 0x00, 0x06, 0x00, 0x01, 0x00, 0x03, 0x03, 0x00, 0x00,
    0x06, 0x00, 0x02, 0x00, 0x33, 0x00, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x07, 0x00, 0x00, 0x40, 0x00, 0x00,
];
const ULP_INFO_MPTCP_CAPTURE: &[u8] = &[
    0x68, 0x00, 0x13, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x6d, 0x70, 0x74, 0x63,
    0x70, 0x00, 0x00, 0x00, 0x58, 0x00, 0x03, 0x00, 0x08, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0xb1, 0x0a, 0x3b, 0x7f,
    0x08, 0x00, 0x08, 0x00, 0xc1, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00,
    0xa9, 0x6e, 0x3d, 0xcf, 0x5b, 0x30, 0x4b, 0x7e, 0x08, 0x00, 0x05, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0xf2, 0xc0, 0xc4, 0x5c,
    0x06, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00,
];

// Linux 7.3.9 `nlmon` capture of an `INET_DIAG_SK_BPF_STORAGES`
// response emitted for `ss --bpf-maps -4 -tln`.
const BPF_STORAGES_RESPONSE_NLA: &[u8] = &[
    0x1c, 0x00, 0x14, 0x80, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x02, 0x00,
    0x18, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x88, 0x77, 0x66, 0x55,
    0x44, 0x33, 0x22, 0x11,
];

#[test]
fn nested_tls_ulp_from_nlmon_capture_round_trips() {
    let attribute = InetDiagAttribute::parse(
        &NlaBuffer::new(ULP_INFO_TLS_CAPTURE).unwrap(),
    )
    .unwrap();
    let InetDiagAttributeValue::UlpInfo(info) = &attribute.value else {
        panic!("expected ULP info");
    };
    assert_eq!(info.name(), Some("tls"));
    let tls = info.tls().unwrap();
    assert_eq!(tls.version(), Some(InetTlsVersion::Tls12));
    assert_eq!(tls.cipher(), Some(InetTlsCipher::AesGcm128));
    assert_eq!(tls.tx_config(), Some(InetTlsConfig::Software));
    assert_eq!(tls.rx_config(), Some(InetTlsConfig::Base));
    assert!(!tls.has_zero_copy_read_only_tx());
    assert!(!tls.has_rx_no_pad());
    assert_eq!(tls.tx_max_payload_length(), Some(0x4000));

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, ULP_INFO_TLS_CAPTURE);
}

#[test]
fn nested_mptcp_ulp_from_nlmon_capture_round_trips() {
    let attribute = InetDiagAttribute::parse(
        &NlaBuffer::new(ULP_INFO_MPTCP_CAPTURE).unwrap(),
    )
    .unwrap();
    let InetDiagAttributeValue::UlpInfo(info) = &attribute.value else {
        panic!("expected ULP info");
    };
    assert_eq!(info.name(), Some("mptcp"));
    let mptcp = info.mptcp().unwrap();
    assert_eq!(mptcp.token_remote(), Some(0));
    assert_eq!(mptcp.token_local(), Some(0x7f3b_0ab1));
    assert_eq!(mptcp.relative_write_sequence(), Some(2));
    assert_eq!(
        mptcp.flags(),
        Some(
            MptcpSubflowFlags::MP_CAPABLE_REMOTE
                | MptcpSubflowFlags::FULLY_ESTABLISHED
                | MptcpSubflowFlags::CONNECTED
        )
    );
    assert_eq!(mptcp.remote_id(), Some(0));
    assert_eq!(mptcp.local_id(), Some(0));
    assert_eq!(mptcp.map_sequence(), Some(0x7e4b_305b_cf3d_6ea9));
    assert_eq!(mptcp.map_subflow_sequence(), Some(1));
    assert_eq!(mptcp.subflow_sequence_offset(), Some(0x5cc4_c0f2));
    assert_eq!(mptcp.map_data_length(), Some(1));
    assert_eq!(mptcp.attributes.len(), 10);

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, ULP_INFO_MPTCP_CAPTURE);
}

#[test]
fn bpf_storage_entries_round_trip_with_nested_attributes() {
    let storage = InetDiagSkBpfStorage::new(vec![
        InetDiagSkBpfStorageAttributeValue::MapId(7).into(),
        InetDiagSkBpfStorageAttributeValue::MapValue(
            InetSkBpfStorageValue::new(vec![0xaa, 0xbb, 0xcc, 0xdd]),
        )
        .into(),
    ]);
    let entry = InetDiagSkBpfStorageEntry::new(
        InetDiagSkBpfStorageEntryValue::Storage(storage),
    )
    .with_flags(NlaFlags::NESTED);
    let attribute =
        InetDiagAttribute::new(InetDiagAttributeValue::SkBpfStorages(
            InetDiagSkBpfStorages::new(vec![entry]),
        ))
        .with_flags(NlaFlags::NESTED);

    let mut raw = Vec::new();
    attribute.emit(&mut raw).unwrap();
    let buffer = NlaBuffer::new(&raw).unwrap();
    let parsed = InetDiagAttribute::parse(&buffer).unwrap();
    assert_eq!(parsed, attribute);
    let InetDiagAttributeValue::SkBpfStorages(storages) = &parsed.value else {
        panic!("expected BPF storages");
    };
    let InetDiagSkBpfStorageEntryValue::Storage(storage) =
        &storages.attributes[0].value
    else {
        panic!("expected storage entry");
    };
    assert_eq!(storage.map_id(), Some(7));
    assert_eq!(
        storage.map_value().unwrap().as_bytes(),
        &[0xaa, 0xbb, 0xcc, 0xdd]
    );
}

#[test]
fn nested_bpf_storages_from_nlmon_capture_round_trip() {
    let attribute = InetDiagAttribute::parse(
        &NlaBuffer::new(BPF_STORAGES_RESPONSE_NLA).unwrap(),
    )
    .unwrap();
    assert_eq!(attribute.flags, NlaFlags::NESTED);

    let InetDiagAttributeValue::SkBpfStorages(storages) = &attribute.value
    else {
        panic!("expected BPF storages");
    };
    assert_eq!(storages.attributes.len(), 1);
    assert_eq!(storages.attributes[0].flags, NlaFlags::NESTED);
    let InetDiagSkBpfStorageEntryValue::Storage(storage) =
        &storages.attributes[0].value
    else {
        panic!("expected storage entry");
    };
    assert_eq!(storage.map_id(), Some(24));
    assert_eq!(
        storage.map_value().unwrap().as_bytes(),
        &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
    );

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, BPF_STORAGES_RESPONSE_NLA);
}

#[test]
fn congestion_names_require_strict_nul_termination() {
    for raw in [
        // Embedded NUL followed by trailing text.
        &[0x08, 0x00, 0x04, 0x00, b'c', b'u', 0, b'x'][..],
        // Missing terminating NUL.
        &[0x06, 0x00, 0x04, 0x00, b'c', b'u'][..],
    ] {
        let buffer = NlaBuffer::new(raw).unwrap();
        assert!(InetDiagAttribute::parse(&buffer).is_err());
    }

    for value in ["a\0b".to_owned(), "a".repeat(16)] {
        let attribute =
            InetDiagAttribute::new(InetDiagAttributeValue::Congestion(value));
        let mut emitted = Vec::new();
        assert!(attribute.emit(&mut emitted).is_err());
    }
}

#[test]
fn ulp_names_reject_embedded_nul_and_excessive_length() {
    for value in ["bad\0name".to_owned(), "a".repeat(16)] {
        let info = InetUlpInfo::new(vec![InetUlpInfoAttribute::new(
            InetUlpInfoAttributeValue::Name(value),
        )]);
        let attribute =
            InetDiagAttribute::new(InetDiagAttributeValue::UlpInfo(info));
        let mut emitted = Vec::new();
        assert!(attribute.emit(&mut emitted).is_err());
    }
}
