// SPDX-License-Identifier: MIT

use std::{net::Ipv4Addr, time::Duration};

use lazy_static::lazy_static;
use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
};

use crate::{
    constants::*,
    inet::{
        attributes::{InetDiagAttribute, InetDiagAttributeValue, MemInfo},
        ExtensionFlags, InetRequest, InetResponse, InetResponseHeader,
        IpProtocol, ShutdownFlags, SocketCookie, SocketId, SocketIdV4,
        SocketIdV6, SocketState, StateFlags, Timer,
    },
    AddressFamily, NlaFlags,
};

lazy_static! {
    static ref REQ_UDP: InetRequest = InetRequest {
        protocol: IpProtocol::Udp,
        extensions: ExtensionFlags::empty(),
        states: StateFlags::ESTABLISHED,
        socket_id: SocketId::v4_dump(),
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
        .with_states(StateFlags::LISTEN | StateFlags::ESTABLISHED);
    assert_eq!(request.family(), AddressFamily::Inet6);
    assert_eq!(request.protocol, IpProtocol::Udp);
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
