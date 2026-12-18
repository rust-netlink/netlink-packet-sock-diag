// SPDX-License-Identifier: MIT

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use lazy_static::lazy_static;
use netlink_packet_core::{Emitable, Parseable};
use smallvec::smallvec;

use crate::{
    constants::*,
    inet::{
        nlas::Nla, ExtensionFlags, InetRequest, InetResponse,
        InetResponseHeader, SocketId, StateFlags, Timer,
    },
};

lazy_static! {
    static ref REQ_UDP: InetRequest = InetRequest {
        family: AF_INET,
        protocol: IPPROTO_UDP,
        extensions: ExtensionFlags::empty(),
        states: StateFlags::ESTABLISHED,
        socket_id: SocketId::new_v4(),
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
            family: AF_INET,
            state: TCP_ESTABLISHED,
            timer: Some(Timer::KeepAlive(Duration::from_millis(0x0000_6080))),
            recv_queue: 0,
            send_queue: 0,
            uid: 1000,
            inode: 0x0029_daa8,
            socket_id: SocketId {
                source_port: 60180,
                destination_port: 443,
                source_address: IpAddr::V4(Ipv4Addr::new(192, 168, 178, 60)),
                destination_address: IpAddr::V4(Ipv4Addr::new(
                    172, 217, 23, 131
                )),
                interface_id: 0,
                cookie: [0x52, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            },
        },
        nlas: smallvec![Nla::Shutdown(0)],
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

    // nlas
    0x05, 0x00, // length = 5
    0x08, 0x00, // type = 8
    0x00, // value (0)
    0x00, 0x00, 0x00
];

#[test]
fn parse_tcp_resp() {
    let parsed = InetResponse::parse(&RESP_TCP_BUF[..]).unwrap();
    assert_eq!(parsed, *RESP_TCP);
}

#[test]
fn emit_tcp_resp() {
    let mut buf = Vec::new();
    RESP_TCP.emit(&mut buf).unwrap();
    assert_eq!(&buf[..], &RESP_TCP_BUF[..]);
}
