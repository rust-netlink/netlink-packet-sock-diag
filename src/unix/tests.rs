// SPDX-License-Identifier: MIT

use lazy_static::lazy_static;
use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
};

use crate::{
    unix::{
        MemInfo, ShowFlags, ShutdownFlags, SocketKind, SocketState, StateFlags,
        UnixDiagAttribute, UnixDiagAttributeValue, UnixDiagName,
        UnixDiagReceiveQueueLength, UnixRequest, UnixResponse,
        UnixResponseHeader, Vfs,
    },
    NlaFlags, SocketCookie,
};

const AF_INET: u8 = libc::AF_INET as u8;
const UNIX_DIAG_SHUTDOWN: u16 = 6;

lazy_static! {
    static ref SOCKET_INFO: UnixRequest = UnixRequest {
        state_flags: StateFlags::all(),
        inode: 0x1234,
        show_flags: ShowFlags::PEER,
        cookie: SocketCookie::NO_COOKIE,
        remains: Vec::new(),
    };
}

#[rustfmt::skip]
static SOCKET_INFO_BUF: [u8; 24] = [
    0x01, // family: AF_UNIX
    0x00, // protocol
    0x00, 0x00, // padding
    0x02, 0x04, 0x00, 0x00, // state_flags - 1 << TCP_ESTABLISHED | 1 << TCP_LISTEN
    0x34, 0x12, 0x00, 0x00, // inode number
    0x04, 0x00, 0x00, 0x00, // show_flags - UDIAG_SHOW_PEER
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // cookie
];

lazy_static! {
    static ref LISTENING: UnixResponse = UnixResponse {
        header: UnixResponseHeader {
            kind: SocketKind::Stream,
            state: SocketState::Listen,
            inode: 20238,
            cookie: SocketCookie::new([
                0xa0, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]),
        },
        attributes: vec![
            UnixDiagAttributeValue::Name(UnixDiagName::Pathname(
                "/tmp/.ICE-unix/1151".into()
            ))
            .into(),
            UnixDiagAttributeValue::ReceiveQueueLength(
                UnixDiagReceiveQueueLength::new(0, 128)
            )
            .into(),
            UnixDiagAttributeValue::Shutdown(ShutdownFlags::empty()).into(),
        ]
    };
}

#[rustfmt::skip]
static LISTENING_BUF: [u8; 60] = [
    0x01, // family: AF_UNIX
    0x01, // type: SOCK_STREAM
    0x0a, // state: TCP_LISTEN
    0x00, // padding
    0x0e, 0x4f, 0x00, 0x00, // inode number
    0xa0, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie

    // NLAs
    0x18, 0x00, // length: 24
    0x00, 0x00, // type: UNIX_DIAG_NAME
    // value: /tmp/.ICE-unix/1151
    0x2f, 0x74, 0x6d, 0x70, 0x2f, 0x2e, 0x49, 0x43, 0x45, 0x2d, 0x75, 0x6e, 0x69, 0x78, 0x2f, 0x31, 0x31, 0x35, 0x31, 0x00,

    0x0c, 0x00, // length: 12
    0x04, 0x00, // type: UNIX_DIAG_RQLEN
    // value: ReceiveQueueLength(0, 128)
    0x00, 0x00, 0x00, 0x00,
    0x80, 0x00, 0x00, 0x00,

    0x05, 0x00, // length: 5
    0x06, 0x00, // type: UNIX_DIAG_SHUTDOWN
    0x00, // value: 0
    0x00, 0x00, 0x00 // padding
];

#[test]
fn parse_listening() {
    let parsed = UnixResponse::parse(&LISTENING_BUF[..]).unwrap();
    assert_eq!(parsed, *LISTENING);
}

#[test]
fn emit_listening() {
    let mut buf = Vec::new();
    LISTENING.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &LISTENING_BUF[..]);
}

#[test]
fn unknown_kind_state_and_shutdown_bits_round_trip() {
    let mut payload = LISTENING_BUF;
    payload[1] = 0x7e;
    payload[2] = 0x7f;
    payload[56] = 0xff;

    let parsed = UnixResponse::parse(&payload[..]).unwrap();
    assert_eq!(parsed.header.kind, SocketKind::Other(0x7e));
    assert_eq!(parsed.header.state, SocketState::Other(0x7f));
    assert_eq!(
        parsed.shutdown_flags(),
        Some(ShutdownFlags::from_bits_retain(0xff))
    );

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &payload[..]);
}

lazy_static! {
    static ref ESTABLISHED: UnixResponse = UnixResponse {
        header: UnixResponseHeader {
            kind: SocketKind::Stream,
            state: SocketState::Established,
            inode: 31927,
            cookie: SocketCookie::new([
                0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ])
        },
        attributes: vec![
            UnixDiagAttributeValue::Name(UnixDiagName::Pathname(
                "/run/user/1000/bus".into()
            ))
            .into(),
            UnixDiagAttributeValue::Peer(31062).into(),
            UnixDiagAttributeValue::ReceiveQueueLength(
                UnixDiagReceiveQueueLength::new(0, 0)
            )
            .into(),
            UnixDiagAttributeValue::Shutdown(ShutdownFlags::empty()).into(),
        ]
    };
}

#[rustfmt::skip]
static ESTABLISHED_BUF: [u8; 68] = [
    0x01, // family: AF_LOCAL
    0x01, // kind: SOCK_STREAM,
    0x01, // state: TCP_ESTABLISHED
    0x00, // padding
    0xb7, 0x7c, 0x00, 0x00, // inode: 31927
    0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie

    // NLAs

    0x17, 0x00, // length: 23
    0x00, 0x00, // type: UNIX_DIAG_NAME
    // value: /run/user/1000/bus
    0x2f, 0x72, 0x75, 0x6e, 0x2f, 0x75, 0x73, 0x65, 0x72, 0x2f, 0x31, 0x30, 0x30, 0x30, 0x2f, 0x62, 0x75, 0x73, 0x00,
    0x00, // padding

    0x08, 0x00, // length: 8
    0x02, 0x00, // type: UNIX_DIAG_PEER
    0x56, 0x79, 0x00, 0x00, // value: 31062

    0x0c, 0x00, // length: 12
    0x04, 0x00, // type: UNIX_DIAG_RQLEN
    // value: ReceiveQueueLength(0, 0)
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,

    0x05, 0x00, // length: 5
    0x06, 0x00, // type: UNIX_DIAG_SHUTDOWN
    0x00, 0x00, 0x00, 0x00 // value: 0
];

#[test]
fn parse_established() {
    let parsed = UnixResponse::parse(&ESTABLISHED_BUF[..]).unwrap();
    assert_eq!(parsed, *ESTABLISHED);
}

#[test]
fn emit_established() {
    let mut buf = Vec::new();
    ESTABLISHED.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &ESTABLISHED_BUF[..]);
}

#[test]
fn connected_socket_uses_second_rqlen_word_for_send_queue() {
    let mut response = (*ESTABLISHED).clone();
    response.attributes = vec![UnixDiagAttributeValue::ReceiveQueueLength(
        UnixDiagReceiveQueueLength::new(17, 29),
    )
    .into()];

    assert_eq!(response.receive_queue_size(), Some(17));
    assert_eq!(response.send_queue_size(), Some(29));
}

#[test]
fn unix_receive_queue_length_round_trips_both_words() {
    let value = UnixDiagReceiveQueueLength::new(0x1234_5678, 0x9abc_def0);
    let mut expected = 0x1234_5678_u32.to_ne_bytes().to_vec();
    expected.extend_from_slice(&0x9abc_def0_u32.to_ne_bytes());

    let mut emitted = Vec::new();
    value.emit(&mut emitted).unwrap();
    assert_eq!(emitted, expected);
    assert_eq!(UnixDiagReceiveQueueLength::parse(&emitted).unwrap(), value);

    for len in [0, 4, 7, 9, 12] {
        assert!(UnixDiagReceiveQueueLength::parse(&vec![0; len]).is_err());
    }
}

#[test]
fn vfs_fields_are_accessible() {
    let vfs = Vfs {
        inode: 42,
        device: 7,
    };
    let mut response = (*ESTABLISHED).clone();
    response.attributes = vec![UnixDiagAttributeValue::Vfs(vfs).into()];

    assert_eq!(response.vfs(), Some(&vfs));
    assert_eq!(vfs.inode, 42);
    assert_eq!(vfs.device, 7);
}

#[test]
fn max_datagram_size_excludes_unix_datagram_overhead() {
    let mut response = (*ESTABLISHED).clone();
    response.attributes =
        vec![UnixDiagAttributeValue::MemInfo(MemInfo::new(0, 4096, 0)).into()];

    assert_eq!(response.max_datagram_size(), Some(4064));
}

#[test]
fn emit_socket_info() {
    let mut buf = Vec::new();
    SOCKET_INFO.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &SOCKET_INFO_BUF[..]);
}

#[test]
fn parse_socket_info_preserves_unknown_flag_bits() {
    let mut payload = SOCKET_INFO_BUF;
    payload[4..8].copy_from_slice(&0x3fff_u32.to_ne_bytes());
    payload[12..16].copy_from_slice(&0xffff_ffff_u32.to_ne_bytes());

    let parsed = UnixRequest::parse(&payload[..]).unwrap();
    assert_eq!(parsed.state_flags.bits(), 0x3fff);
    assert_eq!(parsed.show_flags.bits(), 0xffff_ffff);

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &payload[..]);
}

#[test]
fn parse_rejects_non_unix_request_family() {
    let mut payload = SOCKET_INFO_BUF;
    payload[0] = AF_INET;
    assert!(UnixRequest::parse(&payload[..]).is_err());
}

#[test]
fn parse_rejects_non_unix_response_family() {
    let mut payload = LISTENING_BUF;
    payload[0] = AF_INET;
    assert!(UnixResponse::parse(&payload[..]).is_err());
}

#[test]
fn pending_connections_round_trip() {
    let mut expected = (*LISTENING).clone();
    expected.attributes =
        vec![UnixDiagAttributeValue::PendingConnections(vec![11, 22]).into()];

    let mut payload = Vec::new();
    expected.emit(&mut payload).unwrap();

    let parsed = UnixResponse::parse(&payload).unwrap();
    assert_eq!(parsed, expected);
    assert_eq!(parsed.pending_connections(), Some(&[11, 22][..]));
}

#[test]
fn parse_uid_request_from_nlmon_capture() {
    let payload = UNIX_UID_REQUEST_CAPTURE;

    let parsed = UnixRequest::parse(payload).unwrap();
    assert_eq!(parsed.state_flags.bits(), 0xffff_ffff);
    assert_eq!(parsed.show_flags, ShowFlags::UID);
    assert_eq!(parsed.cookie, SocketCookie::NO_COOKIE);
    assert!(parsed.remains.is_empty());

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(buf, payload);
}

// nlmon capture on Linux 7.3.9 of a request for `UNIX_DIAG_UID`
// (netlink header removed).
const UNIX_UID_REQUEST_CAPTURE: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xb8, 0x1d, 0x03, 0x00,
    0x40, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

#[test]
fn unix_request_preserves_trailing_payload_bytes() {
    let mut payload = UNIX_UID_REQUEST_CAPTURE.to_vec();
    payload.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    let parsed = UnixRequest::parse(&payload).unwrap();
    assert_eq!(parsed.remains, [0xde, 0xad, 0xbe, 0xef]);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, payload);
}

#[test]
fn parse_uid_response_from_nlmon_capture() {
    // nlmon capture on Linux 7.3.9 of the kernel reply to the request above
    // (netlink header removed).
    let payload = vec![
        0x01, 0x02, 0x07, 0x00, 0xb8, 0x1d, 0x03, 0x00, 0x0d, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x07, 0x00, 0xe8, 0x03, 0x00, 0x00,
    ];

    let parsed = UnixResponse::parse(&payload).unwrap();
    assert_eq!(
        parsed.header.cookie,
        SocketCookie::new([0x0d, 0x80, 0, 0, 0, 0, 0, 0])
    );
    assert_eq!(parsed.uid(), Some(1000));
    assert_eq!(parsed.shutdown_flags(), Some(ShutdownFlags::empty()));

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(buf, payload);
}

lazy_static! {
    static ref ABSTRACT_ADDRESS: UnixResponse = UnixResponse {
        header: UnixResponseHeader {
            kind: SocketKind::Stream,
            state: SocketState::Listen,
            inode: 20238,
            cookie: SocketCookie::new([
                0xa0, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]),
        },
        attributes: vec![
            UnixDiagAttributeValue::Name(UnixDiagName::Abstract(
                "1c1440c5f5e2a52e/bus/systemd/\0/bus-api-user".into()
            ))
            .into(),
            UnixDiagAttributeValue::ReceiveQueueLength(
                UnixDiagReceiveQueueLength::new(0, 128)
            )
            .into(),
            UnixDiagAttributeValue::Shutdown(ShutdownFlags::empty()).into(),
        ]
    };
}

#[rustfmt::skip]
static ABSTRACT_ADDRESS_BUF: [u8; 84] = [
    0x01, // family: AF_UNIX
    0x01, // type: SOCK_STREAM
    0x0a, // state: TCP_LISTEN
    0x00, // padding
    0x0e, 0x4f, 0x00, 0x00, // inode number
    0xa0, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie

    // NLAs
    0x30, 0x00, // length: 48
    0x00, 0x00, // type: UNIX_DIAG_NAME
    // value: \01c1440c5f5e2a52e/bus/systemd/\0/bus-api-user
    0x00, 0x31, 0x63, 0x31, 0x34, 0x34, 0x30, 0x63, 0x35, 0x66, 0x35, 0x65, 0x32, 0x61, 0x35, 0x32, 0x65, 0x2f, 0x62, 0x75, 0x73, 0x2f, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x64, 0x2f, 0x00, 0x2f, 0x62, 0x75, 0x73, 0x2d, 0x61, 0x70, 0x69, 0x2d, 0x75, 0x73, 0x65, 0x72,

    0x0c, 0x00, // length: 12
    0x04, 0x00, // type: UNIX_DIAG_RQLEN
    // value: ReceiveQueueLength(0, 128)
    0x00, 0x00, 0x00, 0x00,
    0x80, 0x00, 0x00, 0x00,

    0x05, 0x00, // length: 5
    0x06, 0x00, // type: UNIX_DIAG_SHUTDOWN
    0x00, // value: 0
    0x00, 0x00, 0x00 // padding
];

#[test]
fn parse_abstract_address() {
    let parsed = UnixResponse::parse(&ABSTRACT_ADDRESS_BUF[..]).unwrap();
    assert_eq!(parsed, *ABSTRACT_ADDRESS);
}

#[test]
fn emit_abstract_address() {
    let mut buf = Vec::new();
    ABSTRACT_ADDRESS.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &ABSTRACT_ADDRESS_BUF[..]);
}

#[test]
fn unix_known_attribute_preserves_nla_flags() {
    let flags = NlaFlags::NESTED | NlaFlags::NET_BYTE_ORDER;
    let type_word = UNIX_DIAG_SHUTDOWN | flags.bits();
    let raw = [
        5,
        0,
        (type_word & 0xff) as u8,
        (type_word >> 8) as u8,
        0,
        0,
        0,
        0,
    ];

    let buffer = NlaBuffer::new(&raw).unwrap();
    let attribute = UnixDiagAttribute::parse(&buffer).unwrap();
    assert_eq!(attribute.flags, flags);
    assert_eq!(attribute.kind(), type_word);
    assert_eq!(
        attribute.value,
        UnixDiagAttributeValue::Shutdown(ShutdownFlags::empty())
    );

    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
    assert_eq!(
        attribute.kind() & (NLA_F_NESTED | NLA_F_NET_BYTEORDER),
        NLA_F_NESTED | NLA_F_NET_BYTEORDER
    );
}

#[test]
fn unix_request_header_response_and_value_builders_work() {
    let request = UnixRequest::new()
        .with_state_flags(StateFlags::LISTEN)
        .with_inode(5)
        .with_show_flags(ShowFlags::NAME | ShowFlags::VFS)
        .with_cookie(SocketCookie::new([1; 8]))
        .with_remains(vec![0xaa, 0xbb]);
    assert_eq!(request.inode, 5);
    assert_eq!(request.cookie, SocketCookie::new([1; 8]));
    assert_eq!(request.remains, [0xaa, 0xbb]);
    assert!(request.show_flags.contains(ShowFlags::VFS));

    let header = UnixResponseHeader::new(
        SocketKind::Datagram,
        SocketState::Established,
        9,
        SocketCookie::new([2; 8]),
    )
    .with_state(SocketState::Listen)
    .with_inode(10)
    .with_cookie(SocketCookie::new([3; 8]));
    assert_eq!(header.kind, SocketKind::Datagram);
    assert_eq!(header.inode, 10);
    assert_eq!(header.cookie, SocketCookie::new([3; 8]));

    let attribute =
        UnixDiagAttribute::new(UnixDiagAttributeValue::Vfs(Vfs::new(11, 12)))
            .with_flags(NlaFlags::NESTED);
    assert_eq!(attribute.flags, NlaFlags::NESTED);

    let response = UnixResponse::new(header)
        .with_attributes(vec![attribute])
        .push_attribute(UnixDiagAttribute::default());
    assert_eq!(response.attributes.len(), 2);
    assert_eq!(response.vfs(), Some(&Vfs::new(11, 12)));
}

#[test]
fn unix_meminfo_round_trips_optional_words() {
    let mem = MemInfo::new(1024, 4096, 128)
        .with_backlog_queue_length(2)
        .with_drops(3);
    let mut raw = Vec::new();
    mem.emit(&mut raw).unwrap();
    assert_eq!(raw.len(), 36);
    assert_eq!(MemInfo::parse(&raw).unwrap(), mem);

    let invalid = MemInfo::new(0, 4096, 0).with_drops(3);
    raw.clear();
    assert!(invalid.emit(&mut raw).is_err());
    for len in [0, 24, 30, 40] {
        assert!(MemInfo::parse(&vec![0; len]).is_err());
    }
}

#[test]
fn unix_names_reject_malformed_or_embedded_nul() {
    let trailing = [b'/', 0, b'x'];
    assert!(UnixDiagName::parse(&trailing).is_err());

    for name in [
        UnixDiagName::Pathname("bad\0path".into()),
        UnixDiagName::Pathname("".into()),
        UnixDiagName::Pathname("a".repeat(108).into()),
        UnixDiagName::Abstract(vec![0; 108]),
    ] {
        let attribute =
            UnixDiagAttribute::new(UnixDiagAttributeValue::Name(name));
        let mut emitted = Vec::new();
        assert!(attribute.emit(&mut emitted).is_err());
    }

    let maximum = UnixDiagName::Pathname("a".repeat(107).into());
    let attribute =
        UnixDiagAttribute::new(UnixDiagAttributeValue::Name(maximum));
    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted.len(), 4 + 108);
}

#[test]
fn unix_reserved_header_fields_must_be_zero() {
    let mut request = SOCKET_INFO_BUF;
    request[1] = 1;
    assert!(UnixRequest::parse(&request[..]).is_err());
    request[1] = 0;
    request[2] = 1;
    assert!(UnixRequest::parse(&request[..]).is_err());

    let mut response = LISTENING_BUF;
    response[3] = 1;
    assert!(UnixResponse::parse(&response[..]).is_err());
}
