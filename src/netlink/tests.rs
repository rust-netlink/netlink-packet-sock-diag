// SPDX-License-Identifier: MIT

use netlink_packet_core::{DefaultNla, Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    netlink::{
        Groups, MemInfo, NetlinkDiagAttribute, NetlinkDiagAttributeValue,
        NetlinkProtocol, NetlinkRequest, NetlinkResponse,
        NetlinkResponseHeader, RingInfo, ShowFlags, StateFlags,
    },
    NlaFlags, SocketCookie, SocketKind, SocketState,
};

fn emit<T: Emitable>(value: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    value.emit(&mut buf).unwrap();
    buf
}

#[rustfmt::skip]
static REQUEST_BUF: [u8; 20] = [
    0x10, // family: AF_NETLINK
    0x00, // protocol: NETLINK_ROUTE
    0x00, 0x00, // padding
    0x34, 0x12, 0x00, 0x00, // inode number
    0x01, 0x00, 0x00, 0x00, // show_flags: NDIAG_SHOW_MEMINFO
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // cookie
];

#[test]
fn request_emit_and_parse() {
    let request = NetlinkRequest::new()
        .with_protocol(NetlinkProtocol::Route)
        .with_inode(0x1234)
        .with_show_flags(ShowFlags::MEMINFO)
        .with_cookie(SocketCookie::NO_COOKIE);
    assert_eq!(emit(&request), REQUEST_BUF);
    assert_eq!(NetlinkRequest::parse(&REQUEST_BUF).unwrap(), request);
}

#[test]
fn request_default_is_a_dump_for_all_protocols() {
    let request = NetlinkRequest::default();
    assert_eq!(request.protocol, NetlinkProtocol::All);
    assert_eq!(request.inode, 0);
    assert_eq!(request.show_flags, ShowFlags::empty());
    assert_eq!(request.cookie, SocketCookie::ZERO);
    assert!(request.remains.is_empty());
}

#[test]
fn request_preserves_unknown_show_bits_and_remains() {
    let mut payload = REQUEST_BUF.to_vec();
    payload[8..12].copy_from_slice(&0xffff_ffff_u32.to_ne_bytes());
    payload.extend_from_slice(&[0xaa, 0xbb]);

    let parsed = NetlinkRequest::parse(&payload).unwrap();
    assert_eq!(parsed.show_flags.bits(), 0xffff_ffff);
    assert_eq!(parsed.remains, [0xaa, 0xbb]);
    assert_eq!(emit(&parsed), payload);
}

#[test]
fn request_rejects_wrong_family_padding_and_short_buffer() {
    let mut payload = REQUEST_BUF;
    payload[0] = libc::AF_UNIX as u8;
    assert!(NetlinkRequest::parse(&payload).is_err());

    let mut payload = REQUEST_BUF;
    payload[2] = 1;
    assert!(NetlinkRequest::parse(&payload).is_err());

    for len in 0..REQUEST_BUF.len() {
        assert!(NetlinkRequest::parse(&REQUEST_BUF[..len]).is_err());
    }
}

#[rustfmt::skip]
static LISTENING_BUF: [u8; 64] = [
    0x10, // family: AF_NETLINK
    0x02, // kind: SOCK_DGRAM
    0x00, // protocol: NETLINK_ROUTE
    0x00, // state: NETLINK_UNCONNECTED
    0x78, 0x56, 0x00, 0x00, // portid
    0x00, 0x00, 0x00, 0x00, // dst_portid
    0x05, 0x00, 0x00, 0x00, // dst_group
    0x0e, 0x4f, 0x00, 0x00, // inode number
    0xa0, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie

    // NLAs
    // 1. Groups
    0x08, 0x00, // length: 8
    0x01, 0x00, // type: NETLINK_DIAG_GROUPS
    0x05, 0x00, 0x00, 0x00, // value: groups 1 and 3

    // 2. Flags
    0x08, 0x00, // length: 8
    0x04, 0x00, // type: NETLINK_DIAG_FLAGS
    0x02, 0x00, 0x00, 0x00, // value: NDIAG_FLAG_PKTINFO

    // 3. RxRing
    0x14, 0x00, // length: 20
    0x02, 0x00, // type: NETLINK_DIAG_RX_RING
    0x00, 0x40, 0x00, 0x00, // block_size
    0x04, 0x00, 0x00, 0x00, // block_nr
    0x00, 0x20, 0x00, 0x00, // frame_size
    0x08, 0x00, 0x00, 0x00, // frame_nr
];

#[test]
fn response_parse_and_emit_listening() {
    let response = NetlinkResponse::new(
        NetlinkResponseHeader::new(
            SocketKind::Datagram,
            NetlinkProtocol::Route,
            SocketState::Other(0),
            0x5678,
            20238,
            SocketCookie::new([0xa0, 0x02, 0, 0, 0, 0, 0, 0]),
        )
        .with_dst_group(5),
    )
    .with_attributes(vec![
        NetlinkDiagAttribute::new(NetlinkDiagAttributeValue::Groups(
            IntoIterator::into_iter([1, 3]).collect(),
        )),
        NetlinkDiagAttribute::new(NetlinkDiagAttributeValue::Flags(
            StateFlags::PKTINFO,
        )),
        NetlinkDiagAttribute::new(NetlinkDiagAttributeValue::RxRing(
            RingInfo::new(16 * 1024, 4, 8 * 1024, 8),
        )),
    ]);

    assert_eq!(emit(&response), LISTENING_BUF);
    assert_eq!(NetlinkResponse::parse(&LISTENING_BUF).unwrap(), response);
    assert_eq!(response.state_flags(), Some(StateFlags::PKTINFO));
    assert_eq!(
        response.groups().unwrap().iter().collect::<Vec<_>>(),
        [1, 3]
    );
    assert_eq!(
        response.rx_ring(),
        Some(&RingInfo::new(16 * 1024, 4, 8 * 1024, 8))
    );
    assert_eq!(response.tx_ring(), None);
    assert_eq!(response.mem_info(), None);
}

#[rustfmt::skip]
static ESTABLISHED_BUF: [u8; 88] = [
    0x10, // family: AF_NETLINK
    0x03, // kind: SOCK_RAW
    0x00, // protocol: NETLINK_ROUTE
    0x01, // state: NETLINK_CONNECTED
    0x34, 0x12, 0x00, 0x00, // portid
    0x00, 0x00, 0x00, 0x00, // dst_portid
    0x00, 0x00, 0x00, 0x00, // dst_group
    0x31, 0xd4, 0x00, 0x00, // inode number
    0xbb, 0xcc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cookie

    // NLAs
    // 1. MemInfo
    0x28, 0x00, // length: 40
    0x00, 0x00, // type: NETLINK_DIAG_MEMINFO
    0x00, 0x04, 0x00, 0x00, // sk_rmem_alloc
    0x00, 0x20, 0x00, 0x00, // sk_rcvbuf
    0x00, 0x08, 0x00, 0x00, // sk_wmem_alloc
    0x00, 0x40, 0x00, 0x00, // sk_sndbuf
    0x00, 0x00, 0x00, 0x00, // sk_forward_alloc
    0x00, 0x00, 0x00, 0x00, // sk_wmem_queued
    0x00, 0x00, 0x00, 0x00, // sk_optmem
    0x05, 0x00, 0x00, 0x00, // backlog_queue_length
    0x01, 0x00, 0x00, 0x00, // drops

    // 2. TxRing
    0x14, 0x00, // length: 20
    0x03, 0x00, // type: NETLINK_DIAG_TX_RING
    0x00, 0x10, 0x00, 0x00, // block_size
    0x02, 0x00, 0x00, 0x00, // block_nr
    0x00, 0x08, 0x00, 0x00, // frame_size
    0x04, 0x00, 0x00, 0x00, // frame_nr
];

#[test]
fn response_parse_and_emit_established() {
    let mut mem_info = MemInfo::new();
    mem_info.sk_rmem_alloc = 1024;
    mem_info.sk_rcvbuf = 8192;
    mem_info.sk_wmem_alloc = 2048;
    mem_info.sk_sndbuf = 16384;
    mem_info.backlog_queue_length = Some(5);
    mem_info.drops = Some(1);

    let response = NetlinkResponse::new(NetlinkResponseHeader::new(
        SocketKind::Raw,
        NetlinkProtocol::Route,
        SocketState::Established,
        0x1234,
        54321,
        SocketCookie::new([0xbb, 0xcc, 0, 0, 0, 0, 0, 0]),
    ))
    .with_attributes(vec![
        NetlinkDiagAttribute::new(NetlinkDiagAttributeValue::MemInfo(mem_info)),
        NetlinkDiagAttribute::new(NetlinkDiagAttributeValue::TxRing(
            RingInfo::new(4096, 2, 2048, 4),
        )),
    ]);

    assert_eq!(emit(&response), ESTABLISHED_BUF);
    assert_eq!(NetlinkResponse::parse(&ESTABLISHED_BUF).unwrap(), response);
    assert_eq!(response.mem_info(), Some(&mem_info));
    assert_eq!(response.tx_ring(), Some(&RingInfo::new(4096, 2, 2048, 4)));
    assert_eq!(response.rx_ring(), None);
}

#[test]
fn response_preserves_unknown_values_flags_and_attributes() {
    let attribute = NetlinkDiagAttribute::new(
        NetlinkDiagAttributeValue::Other(DefaultNla::new(99, vec![1, 2, 3])),
    )
    .with_flags(NlaFlags::NESTED | NlaFlags::NET_BYTE_ORDER);
    let response = NetlinkResponse::new(
        NetlinkResponseHeader::new(
            SocketKind::Other(0x7e),
            NetlinkProtocol::Other(0xfe),
            SocketState::Other(0x7f),
            1,
            2,
            SocketCookie::new([1; 8]),
        )
        .with_dst_portid(3)
        .with_dst_group(4),
    )
    .with_attributes(vec![attribute.clone()]);

    let raw = emit(&response);
    let parsed = NetlinkResponse::parse(&raw).unwrap();
    assert_eq!(parsed, response);
    assert_eq!(parsed.header.kind, SocketKind::Other(0x7e));
    assert_eq!(parsed.header.protocol, NetlinkProtocol::Other(0xfe));
    assert_eq!(parsed.header.state, SocketState::Other(0x7f));
    assert_eq!(parsed.header.dst_portid, 3);
    assert_eq!(parsed.header.dst_group, 4);
    assert_eq!(parsed.attributes[0].flags, NlaFlags::all());
    assert_eq!(parsed.attributes[0].value, attribute.value);

    let mut raw_attr = Vec::new();
    attribute.emit(&mut raw_attr).unwrap();
    let parsed_attr =
        NetlinkDiagAttribute::parse(&NlaBuffer::new(&raw_attr).unwrap())
            .unwrap();
    assert_eq!(parsed_attr, attribute);
}

#[test]
fn response_rejects_short_header_and_wrong_family() {
    let mut payload = LISTENING_BUF;
    payload[0] = libc::AF_UNIX as u8;
    assert!(NetlinkResponse::parse(&payload).is_err());

    for len in 0..28 {
        assert!(NetlinkResponse::parse(&LISTENING_BUF[..len]).is_err());
    }
}

#[test]
fn groups_helpers_and_malformed_length() {
    let mut groups = Groups::new();
    groups.add(0);
    groups.add(1);
    groups.add(33);
    assert!(!groups.contains(0));
    assert!(groups.contains(1));
    assert!(!groups.contains(2));
    assert!(groups.contains(33));
    assert_eq!(groups.iter().collect::<Vec<_>>(), [1, 33]);
    assert_eq!(groups.as_words(), &[1, 1]);

    let collected: Groups = IntoIterator::into_iter([1, 2, 34]).collect();
    assert_eq!(collected.iter().collect::<Vec<_>>(), [1, 2, 34]);

    let mut words = Vec::new();
    words.extend_from_slice(&1_u32.to_ne_bytes());
    words.extend_from_slice(&1_u32.to_ne_bytes());
    let parsed = Groups::parse(&words).unwrap();
    assert_eq!(parsed.iter().collect::<Vec<_>>(), [1, 33]);
    assert_eq!(emit(&parsed), words);

    for len in [1, 2, 3, 5, 7] {
        assert!(Groups::parse(&vec![0; len]).is_err());
    }
}

#[test]
fn mem_info_lengths_and_emit_validation() {
    let base = MemInfo::default();
    let with_backlog = base.with_backlog_queue_length(7);
    let with_drops = with_backlog.with_drops(8);

    assert_eq!(emit(&base).len(), 7 * 4);
    assert_eq!(emit(&with_backlog).len(), 8 * 4);
    assert_eq!(emit(&with_drops).len(), 9 * 4);
    assert_eq!(MemInfo::parse(&emit(&base)).unwrap(), base);
    assert_eq!(MemInfo::parse(&emit(&with_backlog)).unwrap(), with_backlog);
    assert_eq!(MemInfo::parse(&emit(&with_drops)).unwrap(), with_drops);

    for len in [0, 4, 24, 27, 29, 31, 33, 37, 40] {
        assert!(MemInfo::parse(&vec![0; len]).is_err());
    }

    let invalid = base.with_drops(1);
    let mut buf = Vec::new();
    assert!(invalid.emit(&mut buf).is_err());
}

#[test]
fn ring_info_round_trips_and_checks_length() {
    let ring = RingInfo::new(0x1234, 2, 0x5678, 4);
    assert_eq!(emit(&ring).len(), 16);
    assert_eq!(RingInfo::parse(&emit(&ring)).unwrap(), ring);
    assert!(RingInfo::parse(&[0; 15]).is_err());
}

#[test]
fn state_flags_preserve_unknown_bits() {
    let flags = StateFlags::all() | StateFlags::from_bits_retain(0x8000_0000);
    assert_eq!(flags.bits(), 0x8000_003f);
    assert!(flags.contains(StateFlags::LISTEN_ALL_NSID));
    assert!(flags.contains(StateFlags::CAP_ACK));
}

#[test]
fn protocol_round_trips_every_byte_and_known_values() {
    for value in u8::MIN..=u8::MAX {
        assert_eq!(NetlinkProtocol::from(value).as_u8(), value);
    }
    assert_eq!(NetlinkProtocol::from(0), NetlinkProtocol::Route);
    assert_eq!(NetlinkProtocol::from(4), NetlinkProtocol::SockDiag);
    assert_eq!(NetlinkProtocol::from(22), NetlinkProtocol::Smc);
    assert_eq!(NetlinkProtocol::from(255), NetlinkProtocol::All);
    assert_eq!(NetlinkProtocol::from(17), NetlinkProtocol::Other(17));
    assert_eq!(NetlinkProtocol::default(), NetlinkProtocol::Route);
    assert_eq!(NetlinkProtocol::All.to_string(), "all");
    assert_eq!(NetlinkProtocol::Other(99).to_string(), "99");
}

#[test]
fn attribute_default_uses_zero_kind_and_no_flags() {
    let attribute = NetlinkDiagAttribute::default();
    assert_eq!(attribute.flags, NlaFlags::empty());
    assert_eq!(attribute.kind(), 0);
    assert_eq!(attribute.kind_bare(), 0);
}
