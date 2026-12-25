// SPDX-License-Identifier: MIT

use std::{
    convert::TryFrom,
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use netlink_packet_core::{
    DefaultMessage, DefaultNla, Emitable, NetlinkDeserializable, NetlinkHeader,
    NetlinkMessagePayload, Nla, Parseable, ParseableParametrized, NLM_F_DUMP,
    NLM_F_REQUEST,
};
use netlink_packet_sock_diag::{
    inet::{
        ExtensionFlags, InetDiagAddressList, InetDiagAttribute,
        InetDiagAttributeValue, InetDiagBbrInfo, InetDiagBpfStorageRequest,
        InetDiagBpfStorageRequestValue, InetDiagBpfStorages, InetDiagBytecode,
        InetDiagDctcpInfo, InetDiagMd5Sig, InetDiagMd5Signatures,
        InetDiagRequestAttribute, InetDiagRequestAttributeValue,
        InetDiagSkBpfStorage, InetDiagSkBpfStorageAttribute,
        InetDiagSkBpfStorageAttributeValue, InetDiagSkBpfStorageEntry,
        InetDiagSkBpfStorageEntryValue, InetDiagSkBpfStorages,
        InetDiagSkV6Only, InetDiagSocketAddress,
        InetDiagSocketExtendedOptionFlags, InetDiagSocketOptionFlags,
        InetDiagSocketOptions, InetDiagVegasInfo, InetRequest, InetResponse,
        InetResponseHeader, InetSkBpfStorageValue, InetTlsCipher,
        InetTlsConfig, InetTlsVersion, InetUlpInfo, InetUlpInfoAttribute,
        InetUlpInfoAttributeValue, InetUlpMptcpAttribute,
        InetUlpMptcpAttributeValue, InetUlpMptcpInfo, InetUlpTlsAttribute,
        InetUlpTlsAttributeValue, InetUlpTlsInfo, IpProtocol, LegacyMemInfo,
        MemInfo, MptcpInfo, MptcpInfoFlags, MptcpSubflowFlags, RawProtocol,
        SctpAssociationState, SctpInfo, SctpPeerCapabilities, SctpSackFlags,
        SctpSocketType, SctpTransportState, ShutdownFlags, SocketCookie,
        SocketId, SocketIdV4, SocketIdV6, SocketState, StateFlags,
        TcpCongestionState, TcpDeliveryRateFlags, TcpEcnOptions, TcpInfo,
        TcpInfoOptions, TcpWindowScale, Timer,
    },
    netlink::{
        Groups as NetlinkGroups, MemInfo as NetlinkMemInfo,
        NetlinkDiagAttribute, NetlinkDiagAttributeValue, NetlinkProtocol,
        NetlinkRequest, NetlinkResponse, NetlinkResponseHeader, RingInfo,
        ShowFlags as NetlinkShowFlags, StateFlags as NetlinkStateFlags,
    },
    unix::{
        MemInfo as UnixMemInfo, ShowFlags, UnixDiagAttribute,
        UnixDiagAttributeValue, UnixDiagName, UnixDiagReceiveQueueLength,
        UnixRequest, UnixResponse, UnixResponseHeader, Vfs,
    },
    AddressFamily, NlaFlags, SockDiagDestroy, SockDiagDirection,
    SockDiagMessage, SockDiagParseContext, SocketKind,
};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
const AF_PACKET: u8 = libc::AF_PACKET as u8;
const INET_ULP_INFO_UNSPEC: u16 = 0;
const SK_DIAG_BPF_STORAGE_PAD: u16 = 1;
const SK_DIAG_BPF_STORAGE_REQ_NONE: u16 = 0;
const TCP_INFO_BASE_LEN: usize = 104;
const TCP_INFO_HISTORICAL_LEN: usize = 232;
const TCP_INFO_CURRENT_LEN: usize = 280;
const SCTP_INFO_LEN: usize = 368;
const MPTCP_INFO_LEN: usize = 96;
const MPTCP_INFO_LINUX_5_9_LEN: usize = 40;

fn emit<T: Emitable>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value.emit(&mut bytes).unwrap();
    bytes
}

fn emit_nla<T: Nla>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value.emit(&mut bytes).unwrap();
    bytes
}

fn assert_payload_round_trip<T>(value: &T)
where
    T: Emitable + Parseable<[u8]> + PartialEq + std::fmt::Debug,
{
    let emitted = emit(value);
    assert_eq!(&<T as Parseable<[u8]>>::parse(&emitted).unwrap(), value);
}

fn request_attribute_round_trip(attribute: InetDiagRequestAttribute) {
    let request =
        InetRequest::new(SocketId::v4_dump()).push_attribute(attribute.clone());
    assert_payload_round_trip(&request);

    let mut raw = emit_nla(&attribute);
    let parsed = InetDiagRequestAttribute::parse(
        &netlink_packet_core::NlaBuffer::new(&raw).unwrap(),
    )
    .unwrap();
    assert_eq!(parsed, attribute);

    raw.clear();
    attribute.emit(&mut raw).unwrap();
    assert!(!raw.is_empty());
}

fn response_attribute_round_trip(attribute: InetDiagAttribute) {
    let mut header = InetResponseHeader::new(SocketId::v4_dump());
    if matches!(attribute.value, InetDiagAttributeValue::PeerAddresses(_)) {
        // Only SCTP associations have peer addresses.
        header.state =
            SocketState::SctpAssociation(SctpAssociationState::Closed);
    }
    let response = InetResponse::new(header).push_attribute(attribute.clone());
    assert_payload_round_trip(&response);

    let raw = emit_nla(&attribute);
    let parsed = InetDiagAttribute::parse(
        &netlink_packet_core::NlaBuffer::new(&raw).unwrap(),
    )
    .unwrap();
    assert_eq!(parsed, attribute);
}

#[test]
fn public_socket_types_and_cookies_are_constructible() {
    fn family_name(family: AddressFamily) -> &'static str {
        match family {
            AddressFamily::Unspec => "unspec",
            AddressFamily::Unix => "unix",
            AddressFamily::Inet => "inet",
            AddressFamily::Ax25 => "ax25",
            AddressFamily::Ipx => "ipx",
            AddressFamily::Appletalk => "appletalk",
            AddressFamily::Netrom => "netrom",
            AddressFamily::Bridge => "bridge",
            AddressFamily::Atmpvc => "atmpvc",
            AddressFamily::X25 => "x25",
            AddressFamily::Inet6 => "inet6",
            AddressFamily::Rose => "rose",
            AddressFamily::Decnet => "decnet",
            AddressFamily::Netbeui => "netbeui",
            AddressFamily::Security => "security",
            AddressFamily::Key => "key",
            AddressFamily::Netlink => "netlink",
            AddressFamily::Packet => "packet",
            AddressFamily::Ash => "ash",
            AddressFamily::Econet => "econet",
            AddressFamily::Atmsvc => "atmsvc",
            AddressFamily::Rds => "rds",
            AddressFamily::Sna => "sna",
            AddressFamily::Irda => "irda",
            AddressFamily::Pppox => "pppox",
            AddressFamily::Wanpipe => "wanpipe",
            AddressFamily::Llc => "llc",
            AddressFamily::Ib => "ib",
            AddressFamily::Mpls => "mpls",
            AddressFamily::Can => "can",
            AddressFamily::Tipc => "tipc",
            AddressFamily::Bluetooth => "bluetooth",
            AddressFamily::Iucv => "iucv",
            AddressFamily::Rxrpc => "rxrpc",
            AddressFamily::Isdn => "isdn",
            AddressFamily::Phonet => "phonet",
            AddressFamily::Ieee802154 => "ieee802154",
            AddressFamily::Caif => "caif",
            AddressFamily::Alg => "alg",
            AddressFamily::Nfc => "nfc",
            AddressFamily::Vsock => "vsock",
            AddressFamily::Kcm => "kcm",
            AddressFamily::Qipcrtr => "qipcrtr",
            AddressFamily::Smc => "smc",
            AddressFamily::Xdp => "xdp",
            AddressFamily::Mctp => "mctp",
            AddressFamily::Other(_) => "other",
            _ => "future",
        }
    }

    let families = [
        AddressFamily::Unspec,
        AddressFamily::Unix,
        AddressFamily::Inet,
        AddressFamily::Ax25,
        AddressFamily::Ipx,
        AddressFamily::Appletalk,
        AddressFamily::Netrom,
        AddressFamily::Bridge,
        AddressFamily::Atmpvc,
        AddressFamily::X25,
        AddressFamily::Inet6,
        AddressFamily::Rose,
        AddressFamily::Decnet,
        AddressFamily::Netbeui,
        AddressFamily::Security,
        AddressFamily::Key,
        AddressFamily::Netlink,
        AddressFamily::Packet,
        AddressFamily::Ash,
        AddressFamily::Econet,
        AddressFamily::Atmsvc,
        AddressFamily::Rds,
        AddressFamily::Sna,
        AddressFamily::Irda,
        AddressFamily::Pppox,
        AddressFamily::Wanpipe,
        AddressFamily::Llc,
        AddressFamily::Ib,
        AddressFamily::Mpls,
        AddressFamily::Can,
        AddressFamily::Tipc,
        AddressFamily::Bluetooth,
        AddressFamily::Iucv,
        AddressFamily::Rxrpc,
        AddressFamily::Isdn,
        AddressFamily::Phonet,
        AddressFamily::Ieee802154,
        AddressFamily::Caif,
        AddressFamily::Alg,
        AddressFamily::Nfc,
        AddressFamily::Vsock,
        AddressFamily::Kcm,
        AddressFamily::Qipcrtr,
        AddressFamily::Smc,
        AddressFamily::Xdp,
        AddressFamily::Mctp,
    ];
    for family in families {
        assert_eq!(family_name(family), family.to_string());
        assert_eq!(AddressFamily::from(u8::from(family)), family);
    }
    assert_eq!(AddressFamily::Local, AddressFamily::Unix);
    assert_eq!(AddressFamily::Route, AddressFamily::Netlink);
    assert_eq!(AddressFamily::Other(0xfe).to_string(), "254");
    assert_eq!(u8::from(AddressFamily::Other(0xfe)), 0xfe);
    assert_eq!(family_name(AddressFamily::Other(0xfe)), "other");
    assert_eq!(family_name(AddressFamily::default()), "unspec");

    fn state_name(state: SocketState) -> &'static str {
        match state {
            SocketState::Other(_) => "other",
            SocketState::Established => "established",
            SocketState::SynSent => "syn_sent",
            SocketState::SynRecv => "syn_recv",
            SocketState::FinWait1 => "fin_wait1",
            SocketState::FinWait2 => "fin_wait2",
            SocketState::TimeWait => "time_wait",
            SocketState::Close => "close",
            SocketState::CloseWait => "close_wait",
            SocketState::LastAck => "last_ack",
            SocketState::Listen => "listen",
            SocketState::Closing => "closing",
            SocketState::NewSynRecv => "new_syn_recv",
            SocketState::BoundInactive => "bound_inactive",
            SocketState::SctpAssociation(_) => "sctp_association",
            _ => "future",
        }
    }

    let states = [
        SocketState::Established,
        SocketState::SynSent,
        SocketState::SynRecv,
        SocketState::FinWait1,
        SocketState::FinWait2,
        SocketState::TimeWait,
        SocketState::Close,
        SocketState::CloseWait,
        SocketState::LastAck,
        SocketState::Listen,
        SocketState::Closing,
        SocketState::NewSynRecv,
        SocketState::BoundInactive,
    ];
    for state in states {
        assert_eq!(
            state_name(state),
            state_name(SocketState::from(state.as_u8()))
        );
        assert_eq!(SocketState::from(u8::from(state)), state);
    }
    let association =
        SocketState::SctpAssociation(SctpAssociationState::Other(0x101));
    assert_eq!(state_name(association), "sctp_association");
    assert_eq!(association.as_u8(), 1);
    assert_eq!(state_name(SocketState::Other(0xff)), "other");
    assert_eq!(state_name(SocketState::default()), "other");

    fn kind_name(kind: SocketKind) -> &'static str {
        match kind {
            SocketKind::Other(_) => "other",
            SocketKind::Stream => "stream",
            SocketKind::Datagram => "datagram",
            SocketKind::Raw => "raw",
            SocketKind::Rdm => "rdm",
            SocketKind::SeqPacket => "seqpacket",
            SocketKind::Dccp => "dccp",
            SocketKind::Packet => "packet",
            _ => "future",
        }
    }

    let kinds = [
        SocketKind::Stream,
        SocketKind::Datagram,
        SocketKind::Raw,
        SocketKind::Rdm,
        SocketKind::SeqPacket,
        SocketKind::Dccp,
        SocketKind::Packet,
    ];
    for kind in kinds {
        assert_eq!(kind_name(kind), kind_name(SocketKind::from(kind.as_u8())));
        assert_eq!(SocketKind::from(u8::from(kind)), kind);
    }
    assert_eq!(kind_name(SocketKind::Other(0xff)), "other");
    assert_eq!(kind_name(SocketKind::default()), "other");

    let shutdown = ShutdownFlags::RECEIVE | ShutdownFlags::SEND;
    assert_eq!(shutdown.bits(), 3);
    let unknown_shutdown = ShutdownFlags::from_bits_retain(0xff);
    assert!(unknown_shutdown.contains(shutdown));
    assert_eq!(unknown_shutdown.bits(), 0xff);

    let nla_flags = NlaFlags::NESTED
        | NlaFlags::NET_BYTE_ORDER
        | NlaFlags::from_bits_retain(1);
    assert_eq!(nla_flags.bits(), 0xc001);
    assert!(nla_flags.contains(NlaFlags::NESTED));

    assert_eq!(SocketCookie::ZERO.as_bytes(), &[0; 8]);
    assert_eq!(SocketCookie::NO_COOKIE.into_bytes(), [0xff; 8]);
    assert!(SocketCookie::NO_COOKIE.is_no_cookie());
    let cookie = SocketCookie::new([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(cookie.as_bytes(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(SocketCookie::from([1; 8]).into_bytes(), [1; 8]);
    assert_eq!(<[u8; 8]>::from(cookie), [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn public_inet_request_and_response_builders_round_trip() {
    let cookie = SocketCookie::new([9, 8, 7, 6, 5, 4, 3, 2]);
    let v4 = SocketIdV4::exact(
        1234,
        443,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 51, 100, 2),
        7,
        cookie,
    )
    .with_interface_id(8)
    .with_cookie(cookie);
    let v4_id = SocketId::v4_exact(v4);
    assert_eq!(v4_id.family(), AddressFamily::Inet);
    assert_eq!(
        v4_id.addresses(),
        (
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        )
    );
    assert_eq!(v4_id.cookie(), cookie);
    assert_eq!(v4_id.source_port(), 1234);
    assert_eq!(v4_id.destination_port(), 443);
    assert_eq!(SocketIdV4::no_cookie().cookie, SocketCookie::NO_COOKIE);

    let v6 = SocketIdV6::exact(
        8080,
        8443,
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::LOCALHOST,
        3,
        SocketCookie::NO_COOKIE,
    )
    .with_interface_id(4)
    .with_cookie(cookie);
    let v6_id = SocketId::v6_exact(v6);
    assert_eq!(v6_id.family(), AddressFamily::Inet6);
    assert_eq!(
        v6_id.addresses(),
        (
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        )
    );
    assert_eq!(v6_id.cookie(), cookie);
    assert_eq!(SocketIdV6::no_cookie().cookie, SocketCookie::NO_COOKIE);
    assert_eq!(SocketId::v4_dump(), SocketId::v4_exact(SocketIdV4::dump()));

    assert_eq!(RawProtocol::NONE.as_u8(), 0);
    assert_eq!(RawProtocol::NONE.as_ip_protocol(), None);
    assert_eq!(RawProtocol::new(17).as_ip_protocol(), Some(IpProtocol::Udp));
    assert_eq!(u8::from(RawProtocol::from(255)), 255);

    let bytecode = InetDiagBytecode::new(vec![0, 4, 0, 0]).unwrap();
    assert_eq!(bytecode.as_bytes(), &[0, 4, 0, 0]);
    assert_eq!(InetDiagBytecode::default().into_bytes(), vec![0, 4, 0, 0]);

    let other_request_attribute =
        InetDiagBpfStorageRequest::new(InetDiagBpfStorageRequestValue::Other(
            DefaultNla::new(SK_DIAG_BPF_STORAGE_REQ_NONE, vec![0xaa]),
        ));
    let bpf_request = InetDiagBpfStorageRequest::new(
        InetDiagBpfStorageRequestValue::MapFd(42),
    )
    .with_flags(NlaFlags::NESTED);
    let request_attributes = vec![
        InetDiagRequestAttribute::new(InetDiagRequestAttributeValue::Bytecode(
            bytecode,
        ))
        .with_flags(NlaFlags::NESTED),
        InetDiagRequestAttribute::new(
            InetDiagRequestAttributeValue::BpfStorages(
                InetDiagBpfStorages::new(vec![
                    bpf_request,
                    other_request_attribute,
                ]),
            ),
        )
        .with_flags(NlaFlags::NESTED),
        InetDiagRequestAttribute::new(InetDiagRequestAttributeValue::Protocol(
            IpProtocol::Other(999),
        )),
        InetDiagRequestAttribute::new(InetDiagRequestAttributeValue::Other(
            DefaultNla::new(99, vec![1, 2, 3]),
        )),
    ];

    let request = InetRequest::new(v4_id.clone())
        .with_protocol(IpProtocol::Udp)
        .with_extensions(
            ExtensionFlags::MEMINFO
                | ExtensionFlags::INFO
                | ExtensionFlags::SKMEMINFO
                | ExtensionFlags::SHUTDOWN
                | ExtensionFlags::from_bits_retain(0x80),
        )
        .with_states(
            StateFlags::ESTABLISHED
                | StateFlags::LISTEN
                | StateFlags::from_bits_retain(1 << 30),
        )
        .with_raw_protocol(RawProtocol::new(17))
        .with_attributes(request_attributes.clone());
    assert_eq!(request.family(), AddressFamily::Inet);
    assert_eq!(request.protocol, IpProtocol::Udp);
    assert_eq!(request.raw_protocol, RawProtocol::new(17));
    assert!(request.extensions.contains(ExtensionFlags::INFO));
    assert!(request.states.contains(StateFlags::LISTEN));
    assert_eq!(request.attributes.len(), 4);
    assert_payload_round_trip(&request);

    let pushed = InetRequest::default()
        .with_attributes(Vec::new())
        .push_attribute(request_attributes[0].clone());
    assert_eq!(pushed.attributes.len(), 1);
    assert_payload_round_trip(&pushed);

    for attribute in request_attributes {
        request_attribute_round_trip(attribute);
    }
    request_attribute_round_trip(InetDiagRequestAttribute::default());

    let v6_request =
        InetRequest::new(SocketId::v6_dump()).with_protocol(IpProtocol::Tcp);
    assert_payload_round_trip(&v6_request);

    let timers = [
        None,
        Some(Timer::Retransmit {
            expires: Duration::from_millis(10),
            retransmits: 1,
        }),
        Some(Timer::KeepAlive {
            expires: Duration::from_millis(20),
            probes: 2,
        }),
        Some(Timer::TimeWait {
            expires: Duration::from_millis(30),
        }),
        Some(Timer::Probe {
            expires: Duration::from_millis(40),
            probes: 3,
        }),
        Some(Timer::DelayAck {
            expires: Duration::from_millis(50),
        }),
        Some(Timer::Other {
            code: 9,
            expires: Duration::from_millis(60),
            retransmits: 4,
        }),
    ];
    assert_eq!(
        Timer::default(),
        Timer::Other {
            code: 0,
            expires: Duration::ZERO,
            retransmits: 0,
        }
    );
    for timer in timers {
        let header = InetResponseHeader::new(v6_id.clone())
            .with_state(SocketState::Established)
            .with_timer(timer)
            .with_recv_queue(11)
            .with_send_queue(12)
            .with_uid(1000)
            .with_inode(13);
        assert_eq!(header.family(), AddressFamily::Inet6);
        assert_payload_round_trip(&header);
    }

    let mut legacy_mem = LegacyMemInfo::new(1, 4);
    legacy_mem.bottom_send_queue = 2;
    legacy_mem.cache = 3;
    assert_eq!(
        LegacyMemInfo::parse(&emit(&legacy_mem)).unwrap(),
        legacy_mem
    );

    let mem_info = MemInfo::default()
        .with_backlog_queue_length(8)
        .with_drops(9);
    assert_eq!(MemInfo::parse(&emit(&mem_info)).unwrap(), mem_info);

    let socket_options = {
        let mut options = InetDiagSocketOptions::new(
            InetDiagSocketOptionFlags::RECV_ERR
                | InetDiagSocketOptionFlags::IS_ICSK
                | InetDiagSocketOptionFlags::from_bits_retain(0x80),
            InetDiagSocketExtendedOptionFlags::BIND_ADDRESS_NO_PORT
                | InetDiagSocketExtendedOptionFlags::DEFER_CONNECT,
        );
        options.remains = vec![0xaa];
        options
    };
    assert_eq!(
        InetDiagSocketOptions::parse(&emit(&socket_options)).unwrap(),
        socket_options
    );

    let mut vegas_info = InetDiagVegasInfo::new(1, 7, 20, 10);
    vegas_info.remains = vec![0xaa];
    let dctcp_info = InetDiagDctcpInfo::new(1, 0, 32, 100, 200);
    let bbr_info = InetDiagBbrInfo::new(123_456, 10, 256, 512);
    let mut local_addresses = InetDiagAddressList::new(vec![
        InetDiagSocketAddress::from_socket_addr(
            "127.0.0.1:1234".parse().unwrap(),
        ),
        InetDiagSocketAddress::from_socket_addr(
            "[2001:db8::1]:4321".parse().unwrap(),
        ),
    ]);
    local_addresses.remains = vec![0xbb];
    let peer_addresses = InetDiagAddressList::new(vec![
        InetDiagSocketAddress::from_socket_addr(
            "192.0.2.1:443".parse().unwrap(),
        ),
    ]);
    let mut md5_address = [0u8; 16];
    md5_address[..4].copy_from_slice(&[192, 0, 2, 1]);
    let md5_entry = InetDiagMd5Sig::new(
        AddressFamily::Inet,
        32,
        md5_address,
        b"public-api-key",
    )
    .unwrap();
    assert_eq!(md5_entry.ip_address(), Some("192.0.2.1".parse().unwrap()));
    let mut md5_signatures = InetDiagMd5Signatures::new(vec![md5_entry]);
    md5_signatures.remains = vec![0xcc];

    let tls_info = InetUlpTlsInfo::new(vec![
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Unspec(vec![1])),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Version(
            InetTlsVersion::Tls12,
        )),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Cipher(
            InetTlsCipher::AesGcm128,
        )),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::TxConfig(
            InetTlsConfig::Software,
        )),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::RxConfig(
            InetTlsConfig::Base,
        )),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::ZeroCopyReadOnlyTx(
            Vec::new(),
        )),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::RxNoPad(Vec::new())),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::TxMaxPayloadLength(
            0x4000,
        )),
        InetUlpTlsAttribute::new(InetUlpTlsAttributeValue::Other(
            DefaultNla::new(99, vec![2]),
        )),
    ]);
    assert_eq!(tls_info.version(), Some(InetTlsVersion::Tls12));
    assert_eq!(tls_info.cipher(), Some(InetTlsCipher::AesGcm128));
    assert_eq!(tls_info.tx_config(), Some(InetTlsConfig::Software));
    assert_eq!(tls_info.rx_config(), Some(InetTlsConfig::Base));
    assert!(tls_info.has_zero_copy_read_only_tx());
    assert!(tls_info.has_rx_no_pad());
    assert_eq!(tls_info.tx_max_payload_length(), Some(0x4000));

    let mptcp_flags = MptcpSubflowFlags::MP_CAPABLE_REMOTE
        | MptcpSubflowFlags::CONNECTED
        | MptcpSubflowFlags::from_bits_retain(1 << 31);
    let mptcp_info = InetUlpMptcpInfo::new(vec![
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Unspec(vec![3])),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::TokenRemote(1)),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::TokenLocal(2)),
        InetUlpMptcpAttribute::new(
            InetUlpMptcpAttributeValue::RelativeWriteSequence(3),
        ),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::MapSequence(4)),
        InetUlpMptcpAttribute::new(
            InetUlpMptcpAttributeValue::MapSubflowSequence(5),
        ),
        InetUlpMptcpAttribute::new(
            InetUlpMptcpAttributeValue::SubflowSequenceOffset(6),
        ),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::MapDataLength(
            7,
        )),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Flags(
            mptcp_flags,
        )),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::RemoteId(8)),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::LocalId(9)),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Padding(
            Vec::new(),
        )),
        InetUlpMptcpAttribute::new(InetUlpMptcpAttributeValue::Other(
            DefaultNla::new(99, vec![4]),
        )),
    ]);
    assert_eq!(mptcp_info.token_remote(), Some(1));
    assert_eq!(mptcp_info.token_local(), Some(2));
    assert_eq!(mptcp_info.relative_write_sequence(), Some(3));
    assert_eq!(mptcp_info.flags(), Some(mptcp_flags));
    assert_eq!(mptcp_info.map_sequence(), Some(4));
    assert_eq!(mptcp_info.map_subflow_sequence(), Some(5));
    assert_eq!(mptcp_info.subflow_sequence_offset(), Some(6));
    assert_eq!(mptcp_info.map_data_length(), Some(7));
    assert_eq!(mptcp_info.remote_id(), Some(8));
    assert_eq!(mptcp_info.local_id(), Some(9));

    let ulp_info = InetUlpInfo::new(vec![
        InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Unspec(vec![
            0x00,
        ]))
        .with_flags(NlaFlags::NESTED),
        InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Name(
            "espintcp".to_owned(),
        )),
        InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Tls(tls_info)),
        InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Mptcp(mptcp_info)),
        InetUlpInfoAttribute::new(InetUlpInfoAttributeValue::Other(
            DefaultNla::new(99, vec![5]),
        )),
    ]);
    assert_eq!(ulp_info.name(), Some("espintcp"));
    assert!(ulp_info.tls().is_some());
    assert!(ulp_info.mptcp().is_some());
    assert_eq!(InetUlpInfoAttribute::default().kind(), INET_ULP_INFO_UNSPEC);
    assert_eq!(
        InetUlpInfo::default().attributes,
        Vec::<InetUlpInfoAttribute>::new()
    );
    assert!(InetUlpTlsInfo::default().attributes.is_empty());
    assert!(InetUlpMptcpInfo::default().attributes.is_empty());
    assert_eq!(InetUlpTlsAttribute::default().kind(), 0);
    assert_eq!(InetUlpMptcpAttribute::default().kind(), 0);

    let storage_value = InetSkBpfStorageValue::new(vec![0xde, 0xad]);
    assert_eq!(storage_value.as_bytes(), &[0xde, 0xad]);
    let padding = InetDiagSkBpfStorageAttribute::new(
        InetDiagSkBpfStorageAttributeValue::Padding(vec![0]),
    )
    .with_flags(NlaFlags::NESTED);
    let storage = InetDiagSkBpfStorage::new(vec![
        padding,
        InetDiagSkBpfStorageAttributeValue::MapId(7).into(),
        InetDiagSkBpfStorageAttributeValue::MapValue(storage_value).into(),
        InetDiagSkBpfStorageAttributeValue::Other(DefaultNla::new(
            99,
            vec![0xef],
        ))
        .into(),
    ]);
    assert_eq!(storage.map_id(), Some(7));
    assert_eq!(
        storage.map_value().map(InetSkBpfStorageValue::as_bytes),
        Some(&[0xde, 0xad][..])
    );
    assert_eq!(
        InetDiagSkBpfStorageAttribute::default().kind(),
        SK_DIAG_BPF_STORAGE_PAD
    );
    let bpf_storages = InetDiagSkBpfStorages::new(vec![
        InetDiagSkBpfStorageEntry::new(
            InetDiagSkBpfStorageEntryValue::Storage(storage),
        )
        .with_flags(NlaFlags::NESTED),
        InetDiagSkBpfStorageEntry::new(InetDiagSkBpfStorageEntryValue::Other(
            DefaultNla::new(99, vec![7]),
        )),
    ]);
    assert_eq!(InetDiagSkBpfStorageEntry::default().kind(), 0);
    assert_eq!(bpf_storages.attributes.len(), 2);

    assert_eq!(InetDiagSkV6Only::default(), InetDiagSkV6Only::DISABLED);
    assert_eq!(InetDiagSkV6Only::from(true), InetDiagSkV6Only::ENABLED);
    assert!(!InetDiagSkV6Only::DISABLED.is_v6_only());
    assert!(InetDiagSkV6Only::new(0x7f).is_v6_only());
    assert_eq!(u8::from(InetDiagSkV6Only::new(0x7f)), 0x7f);

    let response_attribute_values = vec![
        InetDiagAttributeValue::LegacyMemInfo(legacy_mem),
        InetDiagAttributeValue::TcpInfo(TcpInfo::new()),
        InetDiagAttributeValue::VegasInfo(vegas_info),
        InetDiagAttributeValue::Congestion("cubic".to_owned()),
        InetDiagAttributeValue::Tos(1),
        InetDiagAttributeValue::Tc(2),
        InetDiagAttributeValue::MemInfo(mem_info),
        InetDiagAttributeValue::Shutdown(
            ShutdownFlags::RECEIVE | ShutdownFlags::from_bits_retain(0x80),
        ),
        InetDiagAttributeValue::DctcpInfo(dctcp_info),
        InetDiagAttributeValue::Protocol(IpProtocol::Tcp),
        InetDiagAttributeValue::SkV6Only(InetDiagSkV6Only::ENABLED),
        InetDiagAttributeValue::LocalAddresses(local_addresses),
        InetDiagAttributeValue::PeerAddresses(peer_addresses),
        InetDiagAttributeValue::Padding(vec![0xdd]),
        InetDiagAttributeValue::Mark(16),
        InetDiagAttributeValue::BbrInfo(bbr_info),
        InetDiagAttributeValue::ClassId(17),
        InetDiagAttributeValue::Md5Signatures(md5_signatures),
        InetDiagAttributeValue::UlpInfo(ulp_info),
        InetDiagAttributeValue::SkBpfStorages(bpf_storages),
        InetDiagAttributeValue::CgroupId(0x1234_5678_9abc_def0),
        InetDiagAttributeValue::SocketOptions(socket_options),
        InetDiagAttributeValue::Other(DefaultNla::new(99, vec![1, 2, 3])),
    ];
    let response_attributes: Vec<_> = response_attribute_values
        .into_iter()
        .map(|value| {
            InetDiagAttribute::new(value).with_flags(NlaFlags::NET_BYTE_ORDER)
        })
        .collect();
    let response = InetResponse::new(
        InetResponseHeader::new(v4_id)
            .with_state(SocketState::Established)
            .with_timer(Some(Timer::TimeWait {
                expires: Duration::from_millis(75),
            }))
            .with_recv_queue(21)
            .with_send_queue(22)
            .with_uid(1001)
            .with_inode(23),
    )
    .with_attributes(response_attributes.clone());
    assert_eq!(response.vegas_info().unwrap().rtt, 20);
    assert_eq!(response.dctcp_info().unwrap().acked_bytes_total, 200);
    assert_eq!(response.bbr_info().unwrap().bandwidth, 123_456);
    assert_eq!(response.local_addresses().unwrap().addresses.len(), 2);
    assert_eq!(response.peer_addresses().unwrap().addresses.len(), 1);
    assert_eq!(
        response.md5_signatures().unwrap().entries[0].key(),
        b"public-api-key"
    );
    assert!(response.ulp_info().is_some());
    assert_eq!(
        response.ulp_tls_info().unwrap().version(),
        Some(InetTlsVersion::Tls12)
    );
    assert_eq!(response.ulp_mptcp_info().unwrap().token_local(), Some(2));
    assert!(response.sk_bpf_storages().is_some());
    assert_eq!(response.cgroup_id(), Some(0x1234_5678_9abc_def0));
    assert!(response.socket_options().is_some());
    assert_payload_round_trip(&response);

    let pushed = InetResponse::default()
        .with_attributes(Vec::new())
        .push_attribute(response_attributes[0].clone());
    assert_eq!(pushed.attributes.len(), 1);
    assert_payload_round_trip(&pushed);
    for attribute in response_attributes {
        response_attribute_round_trip(attribute);
    }
    response_attribute_round_trip(InetDiagAttribute::default());
}

#[test]
fn public_unix_messages_and_attributes_round_trip() {
    let request = UnixRequest::new()
        .with_state_flags(
            netlink_packet_sock_diag::unix::StateFlags::ESTABLISHED
                | netlink_packet_sock_diag::unix::StateFlags::LISTEN,
        )
        .with_inode(123)
        .with_show_flags(ShowFlags::NAME | ShowFlags::VFS | ShowFlags::ICONS)
        .with_cookie(SocketCookie::NO_COOKIE)
        .with_remains(vec![0xaa, 0xbb]);
    assert_eq!(request.inode, 123);
    assert_eq!(request.cookie, SocketCookie::NO_COOKIE);
    assert_eq!(request.remains, [0xaa, 0xbb]);
    assert_payload_round_trip(&request);
    let default_request = UnixRequest::default();
    assert_eq!(default_request.cookie, SocketCookie::ZERO);
    assert!(default_request.remains.is_empty());
    assert_payload_round_trip(&default_request);

    let vfs = Vfs::new(123, 456);
    assert_eq!(Vfs::parse(&emit(&vfs)).unwrap(), vfs);
    let mem_info = UnixMemInfo::new(4096, 8192, 256)
        .with_backlog_queue_length(7)
        .with_drops(8);
    assert_eq!(UnixMemInfo::parse(&emit(&mem_info)).unwrap(), mem_info);
    let queue_length = UnixDiagReceiveQueueLength::new(5, 6);
    assert_eq!(queue_length.receive_queue, 5);
    assert_eq!(queue_length.send_queue, 6);
    assert_eq!(
        UnixDiagReceiveQueueLength::parse(&emit(&queue_length)).unwrap(),
        queue_length
    );

    let values = vec![
        UnixDiagAttributeValue::Name(UnixDiagName::pathname("/tmp/socket")),
        UnixDiagAttributeValue::Name(UnixDiagName::abstract_name(
            b"abstract".to_vec(),
        )),
        UnixDiagAttributeValue::Vfs(vfs),
        UnixDiagAttributeValue::Peer(300),
        UnixDiagAttributeValue::PendingConnections(vec![11, 22]),
        UnixDiagAttributeValue::ReceiveQueueLength(queue_length),
        UnixDiagAttributeValue::MemInfo(mem_info),
        UnixDiagAttributeValue::Shutdown(
            ShutdownFlags::RECEIVE | ShutdownFlags::from_bits_retain(0x80),
        ),
        UnixDiagAttributeValue::Uid(1000),
        UnixDiagAttributeValue::Other(DefaultNla::new(99, vec![1, 2, 3])),
    ];
    let attributes: Vec<_> = values
        .into_iter()
        .map(|value| UnixDiagAttribute::new(value).with_flags(NlaFlags::NESTED))
        .collect();

    let listen_header = UnixResponseHeader::new(
        SocketKind::Stream,
        SocketState::Listen,
        123,
        SocketCookie::new([1; 8]),
    )
    .with_kind(SocketKind::SeqPacket)
    .with_state(SocketState::Listen)
    .with_inode(124)
    .with_cookie(SocketCookie::new([2; 8]));
    assert_eq!(listen_header.cookie, SocketCookie::new([2; 8]));
    let response =
        UnixResponse::new(listen_header).with_attributes(attributes.clone());
    assert_eq!(response.peer(), Some(300));
    assert_eq!(
        response.name(),
        Some(&UnixDiagName::pathname("/tmp/socket"))
    );
    assert_eq!(response.pending_connections(), Some(&[11, 22][..]));
    assert_eq!(response.vfs(), Some(&vfs));
    assert_eq!(response.mem_info(), Some(mem_info));
    assert!(response
        .shutdown_flags()
        .unwrap()
        .contains(ShutdownFlags::RECEIVE));
    assert_eq!(response.uid(), Some(1000));
    assert_eq!(response.number_of_pending_connections(), Some(5));
    assert_eq!(response.max_number_of_pending_connections(), Some(6));
    assert_eq!(response.receive_queue_size(), None);
    assert_eq!(response.send_queue_size(), None);
    assert_eq!(response.max_datagram_size(), Some(8160));
    assert_eq!(response.memory_used_for_outgoing_data(), Some(256));
    assert_payload_round_trip(&response);

    let established_header = UnixResponseHeader::default()
        .with_kind(SocketKind::Datagram)
        .with_state(SocketState::Established)
        .with_inode(125)
        .with_cookie(SocketCookie::new([3; 8]));
    let established =
        UnixResponse::new(established_header).with_attributes(vec![
            UnixDiagAttributeValue::ReceiveQueueLength(
                UnixDiagReceiveQueueLength::new(77, 88),
            )
            .into(),
        ]);
    assert_eq!(established.number_of_pending_connections(), None);
    assert_eq!(established.max_number_of_pending_connections(), None);
    assert_eq!(established.receive_queue_size(), Some(77));
    assert_eq!(established.send_queue_size(), Some(88));
    assert_payload_round_trip(&established);

    let pushed = UnixResponse::default()
        .with_attributes(Vec::new())
        .push_attribute(attributes[0].clone());
    assert_eq!(pushed.attributes.len(), 1);
    assert_payload_round_trip(&pushed);
    assert_eq!(UnixDiagAttribute::default().kind(), 0);
    assert_eq!(
        UnixDiagName::default(),
        UnixDiagName::abstract_name(Vec::new())
    );
    assert_eq!(
        UnixDiagName::pathname(OsString::from("/tmp/a")),
        UnixDiagName::pathname("/tmp/a")
    );
    let show = ShowFlags::all() | ShowFlags::from_bits_retain(1 << 31);
    assert!(show.contains(ShowFlags::NAME));
    assert_eq!(show.bits() >> 31, 1);
}

#[test]
fn public_netlink_messages_and_attributes_round_trip() {
    for value in u8::MIN..=u8::MAX {
        assert_eq!(NetlinkProtocol::from(value).as_u8(), value);
    }
    assert_eq!(NetlinkProtocol::default(), NetlinkProtocol::Route);
    assert_eq!(NetlinkProtocol::from(4), NetlinkProtocol::SockDiag);
    assert_eq!(NetlinkProtocol::from(255), NetlinkProtocol::All);
    assert_eq!(NetlinkProtocol::from(17), NetlinkProtocol::Other(17));
    assert_eq!(NetlinkProtocol::All.to_string(), "all");
    assert_eq!(NetlinkProtocol::Other(99).to_string(), "99");

    let request = NetlinkRequest::new()
        .with_protocol(NetlinkProtocol::Route)
        .with_inode(123)
        .with_show_flags(
            NetlinkShowFlags::MEMINFO
                | NetlinkShowFlags::GROUPS
                | NetlinkShowFlags::RING_CFG
                | NetlinkShowFlags::FLAGS
                | NetlinkShowFlags::from_bits_retain(1 << 31),
        )
        .with_cookie(SocketCookie::NO_COOKIE)
        .with_remains(vec![0xaa, 0xbb]);
    assert_eq!(request.protocol, NetlinkProtocol::Route);
    assert_eq!(request.inode, 123);
    assert_eq!(request.cookie, SocketCookie::NO_COOKIE);
    assert_eq!(request.remains, [0xaa, 0xbb]);
    assert!(request.show_flags.contains(NetlinkShowFlags::FLAGS));
    assert_eq!(request.show_flags.bits() >> 31, 1);
    assert_payload_round_trip(&request);
    let default_request = NetlinkRequest::default();
    assert_eq!(default_request.protocol, NetlinkProtocol::All);
    assert!(default_request.remains.is_empty());
    assert_payload_round_trip(&default_request);

    let groups: NetlinkGroups = IntoIterator::into_iter([1, 33]).collect();
    assert!(groups.contains(1));
    assert!(groups.contains(33));
    assert!(!groups.contains(2));
    assert_eq!(groups.iter().collect::<Vec<_>>(), [1, 33]);
    assert_eq!(groups.as_words(), &[1, 1]);
    let mut mutable_groups = NetlinkGroups::new();
    mutable_groups.add(0);
    mutable_groups.add(2);
    assert_eq!(mutable_groups.iter().collect::<Vec<_>>(), [2]);
    assert_eq!(NetlinkGroups::default().iter().next(), None);

    let mut mem_info = NetlinkMemInfo::new();
    mem_info.sk_rmem_alloc = 1;
    mem_info.sk_rcvbuf = 2;
    mem_info.sk_wmem_alloc = 3;
    mem_info.sk_sndbuf = 4;
    mem_info.sk_forward_alloc = 5;
    mem_info.sk_wmem_queued = 6;
    mem_info.sk_optmem = 7;
    let mem_info = mem_info.with_backlog_queue_length(8).with_drops(9);
    assert_eq!(NetlinkMemInfo::parse(&emit(&mem_info)).unwrap(), mem_info);
    assert_eq!(NetlinkMemInfo::default(), NetlinkMemInfo::new());

    let ring = RingInfo::new(16 * 1024, 4, 8 * 1024, 8);
    assert_eq!(RingInfo::parse(&emit(&ring)).unwrap(), ring);
    assert_eq!(RingInfo::default(), RingInfo::new(0, 0, 0, 0));

    let header = NetlinkResponseHeader::new(
        SocketKind::Datagram,
        NetlinkProtocol::Route,
        SocketState::Other(0),
        0x5678,
        20238,
        SocketCookie::new([1; 8]),
    )
    .with_kind(SocketKind::Raw)
    .with_protocol(NetlinkProtocol::Route)
    .with_state(SocketState::Established)
    .with_portid(0x5678)
    .with_dst_portid(0x1234)
    .with_dst_group(5)
    .with_inode(20238)
    .with_cookie(SocketCookie::new([2; 8]));
    assert_eq!(header.kind, SocketKind::Raw);
    assert_eq!(header.protocol, NetlinkProtocol::Route);
    assert_eq!(header.state, SocketState::Established);
    assert_eq!(header.portid, 0x5678);
    assert_eq!(header.dst_portid, 0x1234);
    assert_eq!(header.dst_group, 5);
    assert_eq!(header.inode, 20238);
    assert_eq!(header.cookie, SocketCookie::new([2; 8]));
    assert_payload_round_trip(&header);

    let values = vec![
        NetlinkDiagAttributeValue::MemInfo(mem_info),
        NetlinkDiagAttributeValue::Groups(groups.clone()),
        NetlinkDiagAttributeValue::RxRing(ring),
        NetlinkDiagAttributeValue::TxRing(ring),
        NetlinkDiagAttributeValue::Flags(
            NetlinkStateFlags::all()
                | NetlinkStateFlags::from_bits_retain(1 << 31),
        ),
        NetlinkDiagAttributeValue::Other(DefaultNla::new(99, vec![1, 2, 3])),
    ];
    let attributes: Vec<_> = values
        .into_iter()
        .map(|value| {
            NetlinkDiagAttribute::new(value)
                .with_flags(NlaFlags::NET_BYTE_ORDER)
        })
        .collect();
    let response =
        NetlinkResponse::new(header).with_attributes(attributes.clone());
    assert_eq!(response.mem_info(), Some(&mem_info));
    assert_eq!(response.groups(), Some(&groups));
    assert_eq!(response.rx_ring(), Some(&ring));
    assert_eq!(response.tx_ring(), Some(&ring));
    assert_eq!(
        response.state_flags(),
        Some(
            NetlinkStateFlags::all()
                | NetlinkStateFlags::from_bits_retain(1 << 31)
        )
    );
    assert_payload_round_trip(&response);
    assert_eq!(NetlinkResponse::default().mem_info(), None);

    let pushed = NetlinkResponse::default()
        .with_attributes(Vec::new())
        .push_attribute(attributes[0].clone());
    assert_eq!(pushed.attributes.len(), 1);
    assert_payload_round_trip(&pushed);
    assert_eq!(NetlinkDiagAttribute::default().kind(), 0);
    assert_eq!(NetlinkDiagAttribute::default().flags, NlaFlags::empty());

    let raw_attribute = emit_nla(&attributes[5]);
    let parsed = NetlinkDiagAttribute::parse(
        &netlink_packet_core::NlaBuffer::new(&raw_attribute).unwrap(),
    )
    .unwrap();
    assert_eq!(parsed, attributes[5]);
}

#[test]
fn public_message_context_and_destroy_apis_round_trip() {
    fn message_kind(message: &SockDiagMessage) -> &'static str {
        match message {
            SockDiagMessage::InetRequest(_) => "inet-request",
            SockDiagMessage::InetResponse(_) => "inet-response",
            SockDiagMessage::UnixRequest(_) => "unix-request",
            SockDiagMessage::UnixResponse(_) => "unix-response",
            SockDiagMessage::NetlinkRequest(_) => "netlink-request",
            SockDiagMessage::NetlinkResponse(_) => "netlink-response",
            SockDiagMessage::Other(_) => "other",
            _ => "future",
        }
    }

    fn header(message_type: u16, flags: u16) -> NetlinkHeader {
        let mut header = NetlinkHeader::default();
        header.message_type = message_type;
        header.flags = flags;
        header
    }

    assert_eq!(SockDiagDirection::default(), SockDiagDirection::Response);
    let request_context = SockDiagParseContext::request(SOCK_DIAG_BY_FAMILY);
    assert_eq!(request_context.message_type, SOCK_DIAG_BY_FAMILY);
    assert_eq!(request_context.direction, SockDiagDirection::Request);
    assert_eq!(
        SockDiagParseContext::new(
            SOCK_DIAG_BY_FAMILY,
            SockDiagDirection::Request,
        ),
        request_context
    );
    assert_eq!(
        SockDiagParseContext::from_flags(
            SOCK_DIAG_BY_FAMILY,
            NLM_F_REQUEST | NLM_F_DUMP,
        ),
        request_context
    );
    assert_eq!(
        SockDiagParseContext::from_header(&header(
            SOCK_DIAG_BY_FAMILY,
            NLM_F_REQUEST,
        )),
        request_context
    );
    assert_eq!(
        SockDiagParseContext::default().direction,
        SockDiagDirection::Response
    );

    let inet_request = InetRequest::new(SocketId::v4_dump());
    let inet_payload = emit(&inet_request);
    let inet_message = SockDiagMessage::InetRequest(inet_request.clone());
    assert_eq!(message_kind(&inet_message), "inet-request");
    assert!(inet_message.is_inet_request());
    assert!(!inet_message.is_inet_response());
    assert_eq!(inet_message.message_type(), SOCK_DIAG_BY_FAMILY);
    assert_eq!(
        SockDiagMessage::parse_request(&inet_payload).unwrap(),
        inet_message
    );
    assert_eq!(
        SockDiagMessage::parse_with_flags(
            &inet_payload,
            SOCK_DIAG_BY_FAMILY,
            NLM_F_REQUEST,
        )
        .unwrap(),
        inet_message
    );
    assert_eq!(
        SockDiagMessage::parse_with_context(&inet_payload, request_context)
            .unwrap(),
        inet_message
    );
    assert_eq!(
        SockDiagMessage::parse_with_param(&inet_payload, request_context)
            .unwrap(),
        inet_message
    );
    assert_eq!(
        SockDiagMessage::deserialize(
            &header(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST),
            &inet_payload,
        )
        .unwrap(),
        inet_message
    );

    let inet_response = InetResponse::default();
    let response_payload = emit(&inet_response);
    let inet_response_message =
        SockDiagMessage::InetResponse(Box::new(inet_response));
    assert_eq!(message_kind(&inet_response_message), "inet-response");
    assert!(inet_response_message.is_inet_response());
    assert_eq!(
        SockDiagMessage::parse_response(&response_payload).unwrap(),
        inet_response_message
    );

    let unix_request = UnixRequest::new();
    let unix_request_payload = emit(&unix_request);
    let unix_request_message = SockDiagMessage::UnixRequest(unix_request);
    assert_eq!(message_kind(&unix_request_message), "unix-request");
    assert!(unix_request_message.is_unix_request());
    assert_eq!(
        SockDiagMessage::parse_request(&unix_request_payload).unwrap(),
        unix_request_message
    );

    let unix_response = UnixResponse::default();
    let unix_response_payload = emit(&unix_response);
    let unix_response_message =
        SockDiagMessage::UnixResponse(Box::new(unix_response.clone()));
    assert_eq!(message_kind(&unix_response_message), "unix-response");
    assert!(unix_response_message.is_unix_response());
    assert_eq!(
        SockDiagMessage::parse_response(&unix_response_payload).unwrap(),
        unix_response_message
    );

    let netlink_request = NetlinkRequest::new();
    let netlink_request_payload = emit(&netlink_request);
    let netlink_request_message =
        SockDiagMessage::NetlinkRequest(netlink_request);
    assert_eq!(message_kind(&netlink_request_message), "netlink-request");
    assert!(netlink_request_message.is_netlink_request());
    assert_eq!(
        SockDiagMessage::parse_request(&netlink_request_payload).unwrap(),
        netlink_request_message
    );

    let netlink_response = NetlinkResponse::default();
    let netlink_response_payload = emit(&netlink_response);
    let netlink_response_message =
        SockDiagMessage::NetlinkResponse(Box::new(netlink_response));
    assert_eq!(message_kind(&netlink_response_message), "netlink-response");
    assert!(netlink_response_message.is_netlink_response());
    assert_eq!(
        SockDiagMessage::parse_response(&netlink_response_payload).unwrap(),
        netlink_response_message
    );

    let other = SockDiagMessage::Other(DefaultMessage::new(
        SOCK_DESTROY,
        vec![0xde, 0xad],
    ));
    assert_eq!(message_kind(&other), "other");
    assert_eq!(other.message_type(), SOCK_DESTROY);
    assert_eq!(emit(&other), vec![0xde, 0xad]);
    assert_eq!(
        SockDiagMessage::parse_with_flags(
            &[0xde, 0xad],
            SOCK_DESTROY,
            NLM_F_REQUEST,
        )
        .unwrap(),
        other
    );
    let unknown_family =
        SockDiagMessage::parse_request(&[AF_PACKET, 0, 0, 0]).unwrap();
    assert_eq!(message_kind(&unknown_family), "other");
    assert_eq!(unknown_family.message_type(), SOCK_DIAG_BY_FAMILY);
    assert_eq!(emit(&unknown_family), vec![AF_PACKET, 0, 0, 0]);

    let destroy = SockDiagDestroy::new(inet_request.clone());
    assert_eq!(destroy, SockDiagDestroy::inet(inet_request.clone()));
    assert_eq!(destroy, SockDiagDestroy::from(inet_request.clone()));
    assert_eq!(
        destroy,
        SockDiagDestroy::try_from_message(SockDiagMessage::InetRequest(
            inet_request.clone()
        ))
        .unwrap()
    );
    assert_eq!(
        destroy,
        SockDiagDestroy::try_from(SockDiagMessage::InetRequest(
            inet_request.clone()
        ))
        .unwrap()
    );
    assert_eq!(destroy.as_inet(), Some(&inet_request));
    assert_eq!(destroy.message_type(), SOCK_DESTROY);
    let destroy_payload = emit(&destroy);
    assert_eq!(destroy_payload, emit(&inet_request));
    assert_eq!(
        SockDiagDestroy::deserialize(
            &header(SOCK_DESTROY, NLM_F_REQUEST),
            &destroy_payload,
        )
        .unwrap(),
        destroy
    );

    let opaque_destroy = SockDiagDestroy::Other(vec![0xaa, 0xbb]);
    assert_eq!(opaque_destroy.as_inet(), None);
    assert_eq!(opaque_destroy.message_type(), SOCK_DESTROY);
    assert_eq!(
        SockDiagDestroy::deserialize(
            &header(SOCK_DESTROY, NLM_F_REQUEST),
            &[AF_PACKET, 0],
        )
        .unwrap(),
        SockDiagDestroy::Other(vec![AF_PACKET, 0])
    );
    assert_eq!(emit(&opaque_destroy), [0xaa, 0xbb]);
    assert!(SockDiagDestroy::deserialize(
        &header(SOCK_DESTROY, 0),
        &destroy_payload,
    )
    .is_err());
    assert!(SockDiagDestroy::try_from_message(inet_response_message).is_err());
    assert!(SockDiagDestroy::try_from_message(unix_response_message).is_err());
    assert!(SockDiagDestroy::try_from_message(netlink_request_message).is_err());
    assert!(
        SockDiagDestroy::try_from_message(netlink_response_message).is_err()
    );
    assert!(SockDiagDestroy::try_from_message(SockDiagMessage::Other(
        DefaultMessage::new(SOCK_DIAG_BY_FAMILY, Vec::new()),
    ))
    .is_err());
}

#[test]
fn public_tcp_info_types_preserve_current_and_legacy_layouts() {
    fn congestion_name(state: TcpCongestionState) -> &'static str {
        match state {
            TcpCongestionState::Open => "open",
            TcpCongestionState::Disorder => "disorder",
            TcpCongestionState::Cwr => "cwr",
            TcpCongestionState::Recovery => "recovery",
            TcpCongestionState::Loss => "loss",
            TcpCongestionState::Other(_) => "other",
            _ => "future",
        }
    }

    let congestion_states = [
        TcpCongestionState::Open,
        TcpCongestionState::Disorder,
        TcpCongestionState::Cwr,
        TcpCongestionState::Recovery,
        TcpCongestionState::Loss,
    ];
    for state in congestion_states {
        assert_eq!(congestion_name(state), congestion_name(state));
        assert_eq!(TcpCongestionState::from_u8(state.as_u8()), state);
    }
    assert_eq!(congestion_name(TcpCongestionState::Other(0xfe)), "other");

    let options =
        TcpInfoOptions::all() | TcpInfoOptions::from_bits_retain(0x80);
    assert_eq!(options.bits(), 0xff);
    assert!(options.contains(TcpInfoOptions::TIMESTAMPS));

    let scale = TcpWindowScale::new(10, 12).unwrap();
    assert_eq!(scale.send(), 10);
    assert_eq!(scale.receive(), 12);
    assert_eq!(TcpWindowScale::from_wire(scale.as_wire()), scale);
    assert_eq!(TcpWindowScale::default().as_wire(), 0);

    let rate = TcpDeliveryRateFlags::from_wire(0xff);
    assert!(rate.app_limited());
    assert_eq!(rate.fastopen_client_fail(), 3);
    assert_eq!(
        rate.reserved_bits(),
        if cfg!(target_endian = "big") {
            0x1f
        } else {
            0xf8
        }
    );
    assert_eq!(rate.as_wire(), 0xff);

    let ecn_wire = if cfg!(target_endian = "big") {
        0xcf00_1234
    } else {
        0x0012_34f3
    };
    let ecn = TcpEcnOptions::from_wire(ecn_wire);
    assert_eq!(ecn.as_wire(), ecn_wire);
    assert_eq!(ecn.ecn_mode(), 3);
    assert_eq!(ecn.accecn_opt_seen(), 0);
    assert_eq!(ecn.accecn_fail_mode(), 0xf);
    assert_eq!(ecn.options2(), 0x0000_1234);

    let mut info = TcpInfo::new();
    info.state = SocketState::Established;
    info.ca_state = TcpCongestionState::Loss;
    info.options = TcpInfoOptions::SACK | TcpInfoOptions::WSCALE;
    info.wscale = scale;
    info.delivery_rate_flags = rate;
    info.ecn_options = ecn;
    info.remains = vec![0xaa, 0xbb];
    let raw = emit(&info);
    assert_eq!(raw.len(), TCP_INFO_CURRENT_LEN + 2);
    assert_eq!(TcpInfo::parse(&raw).unwrap(), info);
    assert_eq!(TCP_INFO_BASE_LEN, 104);
    assert_eq!(TCP_INFO_HISTORICAL_LEN, 232);
    assert_eq!(TCP_INFO_CURRENT_LEN, 280);

    let short = vec![1; TCP_INFO_BASE_LEN];
    let parsed_short = TcpInfo::parse(&short).unwrap();
    assert!(parsed_short.remains.is_empty());
    let emitted_short = emit(&parsed_short);
    assert_eq!(emitted_short.len(), TCP_INFO_CURRENT_LEN);
    assert_eq!(&emitted_short[..TCP_INFO_BASE_LEN], short);
    assert!(emitted_short[TCP_INFO_BASE_LEN..]
        .iter()
        .all(|byte| *byte == 0));

    assert_eq!(TcpInfo::default(), TcpInfo::new());
    assert_eq!(TcpDeliveryRateFlags::default().as_wire(), 0);
    assert_eq!(TcpEcnOptions::default().as_wire(), 0);
    assert_eq!(TcpCongestionState::default(), TcpCongestionState::Open);
}

#[test]
fn public_sctp_info_preserves_wire_bytes_and_follows_protocol() {
    let raw: Vec<u8> = (0..SCTP_INFO_LEN + 2).map(|byte| byte as u8).collect();
    let info = SctpInfo::parse(&raw).unwrap();
    assert_eq!(info.remains, raw[SCTP_INFO_LEN..]);
    assert_eq!(emit(&info), raw);

    let mut zero_filled = raw[..SCTP_INFO_LEN - 24].to_vec();
    let short = SctpInfo::parse(&zero_filled).unwrap();
    zero_filled.resize(SCTP_INFO_LEN, 0);
    assert_eq!(emit(&short), zero_filled);

    let mut info = SctpInfo::new();
    info.state = SctpAssociationState::ShutdownPending;
    info.peer_capabilities =
        SctpPeerCapabilities::RECONF | SctpPeerCapabilities::IPV4;
    info.sack_flags = SctpSackFlags::SACK_NEEDED;
    info.primary_address =
        InetDiagSocketAddress::from_socket_addr("[::1]:20001".parse().unwrap());
    info.primary_state = SctpTransportState::Active;
    info.socket_type = SctpSocketType::OneToOne;
    let response = InetResponse::default().with_attributes(vec![
        InetDiagAttributeValue::SctpInfo(info.clone()).into(),
        InetDiagAttributeValue::Protocol(IpProtocol::Sctp).into(),
    ]);
    assert_eq!(response.sctp_info(), Some(&info));
    assert_payload_round_trip(&response);
}

#[test]
fn public_sctp_association_header_round_trips() {
    let state =
        SocketState::SctpAssociation(SctpAssociationState::ShutdownSent);
    for timer in [
        None,
        Some(Timer::SctpRetransmit {
            expires: Duration::from_millis(10),
            retransmitted_chunks: 1,
        }),
        Some(Timer::Other {
            code: 1,
            expires: Duration::from_millis(20),
            retransmits: 2,
        }),
    ] {
        let header = InetResponseHeader::default()
            .with_state(state)
            .with_timer(timer);
        assert_payload_round_trip(
            &InetResponse::new(header).push_attribute(
                InetDiagAttributeValue::PeerAddresses(
                    InetDiagAddressList::default(),
                )
                .into(),
            ),
        );
    }
}

#[test]
fn public_mptcp_info_preserves_wire_bytes_and_follows_protocol() {
    let raw: Vec<u8> = (0..MPTCP_INFO_LEN + 2).map(|byte| byte as u8).collect();
    let info = MptcpInfo::parse(&raw).unwrap();
    assert_eq!(info.remains, raw[MPTCP_INFO_LEN..]);
    assert_eq!(emit(&info), raw);

    let mut zero_filled = raw[..MPTCP_INFO_LINUX_5_9_LEN].to_vec();
    let short = MptcpInfo::parse(&zero_filled).unwrap();
    zero_filled.resize(MPTCP_INFO_LEN, 0);
    assert_eq!(emit(&short), zero_filled);

    let mut info = MptcpInfo::new();
    info.flags = MptcpInfoFlags::FALLBACK;
    info.token = 0x1234_5678;
    let response = InetResponse::default().with_attributes(vec![
        InetDiagAttributeValue::MptcpInfo(info.clone()).into(),
    ]);
    assert_eq!(response.mptcp_info(), Some(&info));
    let context =
        SockDiagParseContext::default().with_protocol(IpProtocol::Mptcp);
    assert_eq!(
        InetResponse::parse_with_param(&emit(&response), context).unwrap(),
        response
    );
}
