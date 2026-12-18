// SPDX-License-Identifier: MIT

// Work around a rustc false positive in zerocopy-derived packed structs.
#![allow(uncommon_codepoints)]
#![warn(missing_docs)]

//! Packet types for the Linux `sock_diag` netlink protocol.
//!
//! This crate parses and emits `SOCK_DIAG_BY_FAMILY` requests and responses
//! for INET and Unix-domain sockets, plus typed inet `SOCK_DESTROY`
//! requests. Other sock-diag address families are preserved opaquely in
//! [`SockDiagMessage::Other`] so callers can inspect their raw
//! [`netlink_packet_core::DefaultMessage`] bytes without losing data.
//!
//! Every known wire field is represented by a typed Rust value that
//! preserves unknown enumeration values and flag bits. Parsing is
//! direction-aware through [`SockDiagParseContext`]; use
//! [`SockDiagMessage::parse_with_flags`] when a netlink header is
//! available.

/// Linux UAPI constants used by the `sock_diag` protocol.
pub mod constants;
/// INET and INET6 socket diagnostic messages.
pub mod inet;
/// Combined sock-diag message parsing and socket destruction.
pub mod message;
/// Shared lossless wire types and flag bitmasks.
pub mod types;
/// Unix-domain socket diagnostic messages.
pub mod unix;

#[cfg(all(test, not(target_endian = "big")))]
mod tests;

pub use self::{
    constants::{
        AF_ALG, AF_APPLETALK, AF_ASH, AF_ATMPVC, AF_ATMSVC, AF_AX25,
        AF_BLUETOOTH, AF_BRIDGE, AF_CAIF, AF_CAN, AF_DECNET, AF_ECONET, AF_IB,
        AF_IEEE802154, AF_INET, AF_INET6, AF_IPX, AF_IRDA, AF_ISDN, AF_IUCV,
        AF_KCM, AF_KEY, AF_LLC, AF_MCTP, AF_MPLS, AF_NETBEUI, AF_NETLINK,
        AF_NETROM, AF_NFC, AF_PACKET, AF_PHONET, AF_PPPOX, AF_QIPCRTR, AF_RDS,
        AF_ROSE, AF_RXRPC, AF_SECURITY, AF_SMC, AF_SNA, AF_TIPC, AF_UNIX,
        AF_UNSPEC, AF_VSOCK, AF_WANPIPE, AF_X25, AF_XDP, INET_DIAG_BBRINFO,
        INET_DIAG_CGROUP_ID, INET_DIAG_CLASS_ID, INET_DIAG_CONG,
        INET_DIAG_DCTCPINFO, INET_DIAG_INFO, INET_DIAG_LOCALS, INET_DIAG_MARK,
        INET_DIAG_MD5SIG, INET_DIAG_MEMINFO, INET_DIAG_NONE, INET_DIAG_PAD,
        INET_DIAG_PEERS, INET_DIAG_PROTOCOL, INET_DIAG_REQ_BYTECODE,
        INET_DIAG_REQ_NONE, INET_DIAG_REQ_PROTOCOL,
        INET_DIAG_REQ_SK_BPF_STORAGES, INET_DIAG_SHUTDOWN, INET_DIAG_SKMEMINFO,
        INET_DIAG_SKV6ONLY, INET_DIAG_SK_BPF_STORAGES, INET_DIAG_SOCKOPT,
        INET_DIAG_TCLASS, INET_DIAG_TOS, INET_DIAG_ULP_INFO,
        INET_DIAG_VEGASINFO, INET_ULP_INFO_MPTCP, INET_ULP_INFO_NAME,
        INET_ULP_INFO_TLS, INET_ULP_INFO_UNSPEC, IPPROTO_AH, IPPROTO_BEETPH,
        IPPROTO_COMP, IPPROTO_DCCP, IPPROTO_DSTOPTS, IPPROTO_EGP,
        IPPROTO_ENCAP, IPPROTO_ESP, IPPROTO_FRAGMENT, IPPROTO_GRE,
        IPPROTO_HOPOPTS, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IDP,
        IPPROTO_IGMP, IPPROTO_IP, IPPROTO_IPIP, IPPROTO_IPV6, IPPROTO_MH,
        IPPROTO_MPLS, IPPROTO_MTP, IPPROTO_NONE, IPPROTO_PIM, IPPROTO_PUP,
        IPPROTO_RAW, IPPROTO_ROUTING, IPPROTO_RSVP, IPPROTO_SCTP, IPPROTO_TCP,
        IPPROTO_TP, IPPROTO_UDP, IPPROTO_UDPLITE, SHUT_RD, SHUT_RDWR, SHUT_WR,
        SK_DIAG_BPF_STORAGE, SK_DIAG_BPF_STORAGE_MAP_ID,
        SK_DIAG_BPF_STORAGE_MAP_VALUE, SK_DIAG_BPF_STORAGE_NONE,
        SK_DIAG_BPF_STORAGE_PAD, SK_DIAG_BPF_STORAGE_REP_NONE,
        SK_DIAG_BPF_STORAGE_REQ_MAP_FD, SK_DIAG_BPF_STORAGE_REQ_NONE,
        SOCK_DESTROY, SOCK_DGRAM, SOCK_DIAG_BY_FAMILY, SOCK_PACKET, SOCK_RAW,
        SOCK_RDM, SOCK_SEQPACKET, SOCK_STREAM, TCPF_CA_CWR, TCPF_CA_DISORDER,
        TCPF_CA_LOSS, TCPF_CA_OPEN, TCPF_CA_RECOVERY, TCPI_OPT_ECN,
        TCPI_OPT_ECN_SEEN, TCPI_OPT_SACK, TCPI_OPT_SYN_DATA,
        TCPI_OPT_TFO_CHILD, TCPI_OPT_TIMESTAMPS, TCPI_OPT_USEC_TS,
        TCPI_OPT_WSCALE, TCP_BOUND_INACTIVE, TCP_CA_CWR, TCP_CA_DISORDER,
        TCP_CA_LOSS, TCP_CA_OPEN, TCP_CA_RECOVERY, TCP_CLOSE, TCP_CLOSE_WAIT,
        TCP_CLOSING, TCP_ESTABLISHED, TCP_FIN_WAIT1, TCP_FIN_WAIT2,
        TCP_LAST_ACK, TCP_LISTEN, TCP_NEW_SYN_RECV, TCP_SYN_RECV, TCP_SYN_SENT,
        TCP_TIME_WAIT, UDIAG_SHOW_ICONS, UDIAG_SHOW_MEMINFO, UDIAG_SHOW_NAME,
        UDIAG_SHOW_PEER, UDIAG_SHOW_RQLEN, UDIAG_SHOW_UID, UDIAG_SHOW_VFS,
        UNIX_DIAG_ICONS, UNIX_DIAG_MEMINFO, UNIX_DIAG_NAME, UNIX_DIAG_PEER,
        UNIX_DIAG_RQLEN, UNIX_DIAG_SHUTDOWN, UNIX_DIAG_UID, UNIX_DIAG_VFS,
    },
    message::{
        SockDiagDestroy, SockDiagDirection, SockDiagMessage,
        SockDiagParseContext,
    },
    types::{
        AddressFamily, NlaFlags, ShutdownFlags, SocketCookie, SocketKind,
        SocketState, NO_COOKIE,
    },
};
pub use netlink_packet_core::IpProtocol;
