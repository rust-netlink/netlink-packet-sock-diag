// SPDX-License-Identifier: MIT

use std::{ffi::OsStr, time::Duration};

use netlink_packet_core::{
    Emitable, NetlinkDeserializable, NetlinkHeader, ParseableParametrized,
    NLM_F_DUMP, NLM_F_MULTIPART, NLM_F_REQUEST,
};

use crate::{
    inet::{
        attributes::InetDiagAttributeValue as InetAttributeValue,
        InetDiagRequestAttributeValue as InetRequestValue, InetDiagSkV6Only,
        InetDiagSocketOptionFlags, InetResponseHeader, IpProtocol, RawProtocol,
        SocketCookie, SocketId, SocketIdV6, SocketState, Timer,
    },
    unix::{
        attributes::{
            UnixDiagAttributeValue as UnixAttributeValue, UnixDiagName, Vfs,
        },
        ShutdownFlags, SocketKind, UnixResponseHeader,
    },
    AddressFamily, NlaFlags, SockDiagDirection, SockDiagMessage,
    SockDiagParseContext,
};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_SKV6ONLY: u16 = 11;

fn netlink_header(message_type: u16, flags: u16) -> NetlinkHeader {
    let mut header = NetlinkHeader::default();
    header.message_type = message_type;
    header.flags = flags;
    header
}

fn assert_round_trip(
    payload: &[u8],
    header: &NetlinkHeader,
) -> SockDiagMessage {
    let message = SockDiagMessage::deserialize(header, payload).unwrap();
    let mut emitted = Vec::new();
    message.emit(&mut emitted).unwrap();
    assert_eq!(emitted, payload);
    message
}

// nlmon capture on Linux 7.3.9 of an IPv4 TCP dump request made by
// `ss -tanp` (netlink header removed).
const INET_REQUEST: &[u8] = &[
    0x02, 0x06, 0x00, 0x00, 0xff, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn inet_request_from_nlmon_capture_round_trips() {
    let header =
        netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP);
    let message = assert_round_trip(INET_REQUEST, &header);

    let SockDiagMessage::InetRequest(request) = &message else {
        panic!("expected an INET request");
    };
    assert_eq!(request.family(), AddressFamily::Inet);
    assert_eq!(request.protocol, crate::IpProtocol::Tcp);
    assert_eq!(request.states.bits(), 0x3fff);
}

#[test]
fn direction_aware_context_disambiguates_nlmon_request() {
    let request_context = SockDiagParseContext::request(SOCK_DIAG_BY_FAMILY);
    let parsed =
        SockDiagMessage::parse_with_param(INET_REQUEST, request_context)
            .unwrap();
    assert!(parsed.is_inet_request());

    let response_context = SockDiagParseContext::default();
    assert!(
        SockDiagMessage::parse_with_param(INET_REQUEST, response_context)
            .is_err()
    );

    let header =
        netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP);
    let from_header = SockDiagParseContext::from_header(&header);
    assert_eq!(from_header.direction, SockDiagDirection::Request);
    assert_eq!(from_header.message_type, SOCK_DIAG_BY_FAMILY);
}

// Linux 7.3.9 `nlmon` captures of request attributes emitted by `ss`,
// `ss -M`, `ss --bpf-maps`, and a raw-socket request (netlink header
// removed).
const BYTECODE_REQUEST: &[u8] = &[
    0x02, 0x06, 0x00, 0x00, 0x37, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
    0x08, 0x10, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];
const PROTOCOL_REQUEST: &[u8] = &[
    0x02, 0x06, 0x00, 0x00, 0xff, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
    0x06, 0x01, 0x00, 0x00,
];
const BPF_STORAGES_REQUEST: &[u8] = &[
    0x02, 0x06, 0x00, 0x00, 0xff, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x80,
];
const RAW_PROTOCOL_REQUEST: &[u8] = &[
    0x02, 0xff, 0x00, 0x01, 0xff, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn inet_request_attributes_from_nlmon_captures_round_trip() {
    let header =
        netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP);

    let bytecode = assert_round_trip(BYTECODE_REQUEST, &header);
    let SockDiagMessage::InetRequest(request) = &bytecode else {
        panic!("expected an INET request");
    };
    assert_eq!(request.attributes.len(), 1);
    assert_eq!(
        request.attributes[0].value,
        InetRequestValue::Bytecode(
            crate::inet::InetDiagBytecode::new(vec![
                0x08, 0x10, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ])
            .unwrap()
        )
    );

    let protocol = assert_round_trip(PROTOCOL_REQUEST, &header);
    let SockDiagMessage::InetRequest(request) = &protocol else {
        panic!("expected an INET request");
    };
    assert_eq!(
        request.attributes[0].value,
        InetRequestValue::Protocol(IpProtocol::Mptcp)
    );

    let bpf = assert_round_trip(BPF_STORAGES_REQUEST, &header);
    let SockDiagMessage::InetRequest(request) = &bpf else {
        panic!("expected an INET request");
    };
    assert_eq!(request.attributes[0].flags, NlaFlags::NESTED);
    assert!(matches!(
        &request.attributes[0].value,
        InetRequestValue::BpfStorages(storages) if storages.attributes.is_empty()
    ));

    let raw = assert_round_trip(RAW_PROTOCOL_REQUEST, &header);
    let SockDiagMessage::InetRequest(request) = &raw else {
        panic!("expected an INET request");
    };
    assert_eq!(request.protocol, IpProtocol::Raw);
    assert_eq!(request.raw_protocol, RawProtocol::new(1));
    assert_eq!(
        request.raw_protocol.as_ip_protocol(),
        Some(IpProtocol::Icmp)
    );
}

// nlmon capture on Linux 7.3.9 of the kernel reply to `ss -tanp` for a
// listener bound to [::1]:43210 (netlink header removed).
const INET6_LISTENER_RESPONSE: &[u8] = &[
    0x0a, 0x0a, 0x00, 0x00, 0xa8, 0xca, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0xc0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x42, 0x19, 0x03, 0x00,
    0x05, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x15, 0x00, 0x98, 0xe0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x16, 0x00, 0x12, 0x00, 0x00, 0x00,
];

#[test]
fn inet6_response_from_nlmon_capture_round_trips() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let message = assert_round_trip(INET6_LISTENER_RESPONSE, &header);

    let SockDiagMessage::InetResponse(response) = message else {
        panic!("expected an INET response");
    };
    let response = *response;
    assert_eq!(
        response.header,
        InetResponseHeader {
            state: SocketState::Listen,
            timer: None,
            socket_id: SocketId::V6(SocketIdV6 {
                source_port: 43210,
                destination_port: 0,
                source_address: "::1".parse().unwrap(),
                destination_address: "::".parse().unwrap(),
                interface_id: 0,
                cookie: SocketCookie::new([0x13, 0xc0, 0, 0, 0, 0, 0, 0,]),
            }),
            recv_queue: 0,
            send_queue: 4,
            uid: 1000,
            inode: 0x0003_1942,
        }
    );
    assert!(response.attributes.iter().any(|attribute| {
        attribute.value == InetAttributeValue::Shutdown(ShutdownFlags::empty())
    }));
    assert!(response.attributes.iter().any(|attribute| attribute.value
        == InetAttributeValue::SkV6Only(InetDiagSkV6Only::ENABLED)));
    assert_eq!(response.cgroup_id(), Some(0xe098));
    let options = response.socket_options().unwrap();
    assert_eq!(
        options.flags,
        InetDiagSocketOptionFlags::IS_ICSK | InetDiagSocketOptionFlags::MC_LOOP
    );
    assert_eq!(
        response
            .attributes
            .iter()
            .filter(|attribute| {
                matches!(attribute.value, InetAttributeValue::Other(_))
            })
            .count(),
        0
    );
}

#[test]
fn skv6only_preserves_unknown_wire_bytes_from_nlmon_capture() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let mut payload = INET6_LISTENER_RESPONSE.to_vec();
    let marker = [
        0x05,
        0x00,
        INET_DIAG_SKV6ONLY as u8,
        (INET_DIAG_SKV6ONLY >> 8) as u8,
        0x01,
        0x00,
        0x00,
        0x00,
    ];
    let offset = payload
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("capture must contain INET_DIAG_SKV6ONLY");
    payload[offset + 4] = 0x7f;

    let SockDiagMessage::InetResponse(response) =
        assert_round_trip(&payload, &header)
    else {
        panic!("expected an INET response");
    };
    let sk_v6_only = response
        .attributes
        .iter()
        .find_map(|attribute| match &attribute.value {
            InetAttributeValue::SkV6Only(value) => Some(*value),
            _ => None,
        })
        .unwrap();
    assert_eq!(sk_v6_only, InetDiagSkV6Only::new(0x7f));
    assert_eq!(sk_v6_only.as_u8(), 0x7f);
    assert!(sk_v6_only.is_v6_only());
}

#[test]
fn captured_inet6_socket_id_builds_via_exact_constructor() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let SockDiagMessage::InetResponse(response) =
        assert_round_trip(INET6_LISTENER_RESPONSE, &header)
    else {
        panic!("expected an INET response");
    };

    let socket_id = SocketId::v6_exact(SocketIdV6::exact(
        43210,
        0,
        "::1".parse().unwrap(),
        "::".parse().unwrap(),
        0,
        SocketCookie::new([0x13, 0xc0, 0, 0, 0, 0, 0, 0]),
    ));
    assert_eq!(response.header.socket_id, socket_id);
    assert_eq!(response.header.family(), AddressFamily::Inet6);
}

// nlmon capture on Linux 7.3.9 of the kernel's TIME_WAIT reply for the
// controlled loopback connection 127.0.0.1:43221 -> 127.0.0.1:43220
// (netlink header removed).
const TIME_WAIT_RESPONSE: &[u8] = &[
    0x02, 0x06, 0x03, 0x00, 0xa8, 0xd5, 0xa8, 0xd4, 0x7f, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x7f, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xc0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xe9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn timewait_response_from_nlmon_capture_round_trips() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let message = assert_round_trip(TIME_WAIT_RESPONSE, &header);

    let SockDiagMessage::InetResponse(response) = message else {
        panic!("expected an INET response");
    };
    assert_eq!(response.header.state, SocketState::TimeWait);
    assert_eq!(
        response.header.timer,
        Some(Timer::TimeWait {
            expires: Duration::from_millis(0xe9ff),
        })
    );
    assert_eq!(response.header.socket_id.source_port(), 43221);
    assert_eq!(response.header.socket_id.destination_port(), 43220);
}

// nlmon capture on Linux 7.3.9 of the kernel reply for the controlled
// listener bound to `/tmp/rust-netlink-sock-diag-nlmon.sock`
// (netlink header removed).
const UNIX_PATHNAME_RESPONSE: &[u8] = &[
    0x01, 0x01, 0x0a, 0x00, 0x45, 0x19, 0x03, 0x00, 0x0c, 0xb0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x2f, 0x74, 0x6d, 0x70,
    0x2f, 0x72, 0x75, 0x73, 0x74, 0x2d, 0x6e, 0x65, 0x74, 0x6c, 0x69, 0x6e,
    0x6b, 0x2d, 0x73, 0x6f, 0x63, 0x6b, 0x2d, 0x64, 0x69, 0x61, 0x67, 0x2d,
    0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x2e, 0x73, 0x6f, 0x63, 0x6b, 0x00, 0x00,
    0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn unix_pathname_response_from_nlmon_capture_round_trips() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let message = assert_round_trip(UNIX_PATHNAME_RESPONSE, &header);

    let SockDiagMessage::UnixResponse(response) = message else {
        panic!("expected a Unix response");
    };
    assert_eq!(
        response.header,
        UnixResponseHeader {
            kind: SocketKind::Stream,
            state: SocketState::Listen,
            inode: 0x0003_1945,
            cookie: SocketCookie::new([0x0c, 0xb0, 0, 0, 0, 0, 0, 0]),
        }
    );
    match response.name() {
        Some(UnixDiagName::Pathname(path)) => {
            assert_eq!(
                path,
                OsStr::new("/tmp/rust-netlink-sock-diag-nlmon.sock")
            );
        }
        _ => panic!("expected a filesystem socket name"),
    }
    assert_eq!(response.number_of_pending_connections(), Some(0));
    assert_eq!(response.max_number_of_pending_connections(), Some(4));
    assert!(response.attributes.iter().any(|attribute| {
        attribute.value == UnixAttributeValue::Shutdown(ShutdownFlags::empty())
    }));
}

// nlmon capture on Linux 7.3.9 of the kernel reply for the controlled
// abstract listener `@rust-netlink-sock-diag-nlmon`
// (netlink header removed).
const UNIX_ABSTRACT_RESPONSE: &[u8] = &[
    0x01, 0x01, 0x0a, 0x00, 0x48, 0x19, 0x03, 0x00, 0x18, 0xb0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x72, 0x75, 0x73,
    0x74, 0x2d, 0x6e, 0x65, 0x74, 0x6c, 0x69, 0x6e, 0x6b, 0x2d, 0x73, 0x6f,
    0x63, 0x6b, 0x2d, 0x64, 0x69, 0x61, 0x67, 0x2d, 0x6e, 0x6c, 0x6d, 0x6f,
    0x6e, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn unix_abstract_response_from_nlmon_capture_round_trips() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let message = assert_round_trip(UNIX_ABSTRACT_RESPONSE, &header);

    let SockDiagMessage::UnixResponse(response) = message else {
        panic!("expected a Unix response");
    };
    assert_eq!(response.header.inode, 0x0003_1948);
    match response.name() {
        Some(UnixDiagName::Abstract(name)) => {
            assert_eq!(name, b"rust-netlink-sock-diag-nlmon");
        }
        _ => panic!("expected an abstract socket name"),
    }
    assert_eq!(response.number_of_pending_connections(), Some(0));
    assert_eq!(response.max_number_of_pending_connections(), Some(4));
}

// nlmon capture on Linux 7.3.9 of a controlled Unix listener at
// `/tmp/rust-netlink-sock-diag-vfs.sock` with one unaccepted connection
// (netlink header removed).
const UNIX_VFS_RESPONSE: &[u8] = &[
    0x01, 0x01, 0x0a, 0x00, 0xdc, 0xe0, 0x03, 0x00, 0x1b, 0xd0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0x2f, 0x74, 0x6d, 0x70,
    0x2f, 0x72, 0x75, 0x73, 0x74, 0x2d, 0x6e, 0x65, 0x74, 0x6c, 0x69, 0x6e,
    0x6b, 0x2d, 0x73, 0x6f, 0x63, 0x6b, 0x2d, 0x64, 0x69, 0x61, 0x67, 0x2d,
    0x76, 0x66, 0x73, 0x2e, 0x73, 0x6f, 0x63, 0x6b, 0x00, 0x00, 0x00, 0x00,
    0x0c, 0x00, 0x01, 0x00, 0x23, 0x44, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x03, 0x00, 0xdd, 0xe0, 0x03, 0x00, 0x0c, 0x00, 0x04, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x28, 0x00, 0x05, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x40, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn unix_vfs_icons_and_meminfo_from_nlmon_capture_round_trip() {
    let header = netlink_header(SOCK_DIAG_BY_FAMILY, NLM_F_MULTIPART);
    let message = assert_round_trip(UNIX_VFS_RESPONSE, &header);
    let SockDiagMessage::UnixResponse(response) = message else {
        panic!("expected a Unix response");
    };
    assert_eq!(
        response.header,
        UnixResponseHeader {
            kind: SocketKind::Stream,
            state: SocketState::Listen,
            inode: 0x0003_e0dc,
            cookie: SocketCookie::new([0x1b, 0xd0, 0, 0, 0, 0, 0, 0]),
        }
    );
    match response.name() {
        Some(UnixDiagName::Pathname(path)) => {
            assert_eq!(path, OsStr::new("/tmp/rust-netlink-sock-diag-vfs.sock"))
        }
        _ => panic!("expected a filesystem socket name"),
    }
    assert_eq!(response.vfs(), Some(&Vfs::new(0x4423, 35)));
    assert_eq!(response.pending_connections(), Some(&[0x0003_e0dd][..]));
    assert_eq!(response.number_of_pending_connections(), Some(1));
    assert_eq!(response.max_number_of_pending_connections(), Some(4));

    let mem = response.mem_info().unwrap();
    assert_eq!(mem.sk_rmem_alloc, 0);
    assert_eq!(mem.sk_rcvbuf, 212_992);
    assert_eq!(mem.sk_wmem_alloc, 0);
    assert_eq!(mem.sk_sndbuf, 212_992);
    assert_eq!(mem.sk_forward_alloc, 0);
    assert_eq!(mem.sk_wmem_queued, 0);
    assert_eq!(mem.sk_optmem, 0);
    assert_eq!(mem.backlog_queue_length, Some(0));
    assert_eq!(mem.drops, Some(0));
    assert_eq!(response.max_datagram_size(), Some(212_960));
    assert_eq!(response.shutdown_flags(), Some(ShutdownFlags::empty()));
}
