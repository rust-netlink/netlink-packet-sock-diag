// SPDX-License-Identifier: MIT

use std::fmt;

use bitflags::bitflags;
use netlink_packet_core::{NLA_F_NESTED, NLA_F_NET_BYTEORDER};

use crate::constants::*;

/// The eight-byte opaque socket cookie carried by sock-diag messages.
///
/// A zero cookie is used for dump requests. Exact socket queries use the
/// cookie returned by an earlier response, or [`SocketCookie::NO_COOKIE`]
/// when the kernel should match the socket without validating its cookie.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub struct SocketCookie([u8; 8]);

impl SocketCookie {
    /// Cookie value used by dump requests.
    pub const ZERO: Self = Self([0; 8]);

    /// Sentinel requesting that cookie validation be skipped.
    pub const NO_COOKIE: Self = Self([0xff; 8]);

    /// Construct a cookie from its exact eight-byte wire representation.
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// Return the exact eight-byte wire representation.
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Consume the cookie and return its exact wire bytes.
    pub const fn into_bytes(self) -> [u8; 8] {
        self.0
    }

    /// Return whether this is the kernel's no-cookie sentinel.
    pub fn is_no_cookie(&self) -> bool {
        self.0 == NO_COOKIE
    }
}

impl From<[u8; 8]> for SocketCookie {
    fn from(bytes: [u8; 8]) -> Self {
        Self::new(bytes)
    }
}

impl From<SocketCookie> for [u8; 8] {
    fn from(cookie: SocketCookie) -> Self {
        cookie.into_bytes()
    }
}

/// Raw no-cookie sentinel shared by inet and Unix socket identifiers.
pub const NO_COOKIE: [u8; 8] = [0xff; 8];

/// An address family value from `<sys/socket.h>` / Linux UAPI.
///
/// Values not known to this crate are preserved in [`AddressFamily::Other`]
/// so packets can be re-emitted without losing information.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum AddressFamily {
    /// `AF_UNSPEC`
    #[default]
    Unspec,
    /// `AF_UNIX` (also `AF_LOCAL`)
    Unix,
    /// `AF_INET`
    Inet,
    /// `AF_AX25`
    Ax25,
    /// `AF_IPX`
    Ipx,
    /// `AF_APPLETALK`
    Appletalk,
    /// `AF_NETROM`
    Netrom,
    /// `AF_BRIDGE`
    Bridge,
    /// `AF_ATMPVC`
    Atmpvc,
    /// `AF_X25`
    X25,
    /// `AF_INET6`
    Inet6,
    /// `AF_ROSE`
    Rose,
    /// `AF_DECnet`
    Decnet,
    /// `AF_NETBEUI`
    Netbeui,
    /// `AF_SECURITY`
    Security,
    /// `AF_KEY`
    Key,
    /// `AF_NETLINK` (also `AF_ROUTE`)
    Netlink,
    /// `AF_PACKET`
    Packet,
    /// `AF_ASH`
    Ash,
    /// `AF_ECONET`
    Econet,
    /// `AF_ATMSVC`
    Atmsvc,
    /// `AF_RDS`
    Rds,
    /// `AF_SNA`
    Sna,
    /// `AF_IRDA`
    Irda,
    /// `AF_PPPOX`
    Pppox,
    /// `AF_WANPIPE`
    Wanpipe,
    /// `AF_LLC`
    Llc,
    /// `AF_IB`
    Ib,
    /// `AF_MPLS`
    Mpls,
    /// `AF_CAN`
    Can,
    /// `AF_TIPC`
    Tipc,
    /// `AF_BLUETOOTH`
    Bluetooth,
    /// `AF_IUCV`
    Iucv,
    /// `AF_RXRPC`
    Rxrpc,
    /// `AF_ISDN`
    Isdn,
    /// `AF_PHONET`
    Phonet,
    /// `AF_IEEE802154`
    Ieee802154,
    /// `AF_CAIF`
    Caif,
    /// `AF_ALG`
    Alg,
    /// `AF_NFC`
    Nfc,
    /// `AF_VSOCK`
    Vsock,
    /// `AF_KCM`
    Kcm,
    /// `AF_QIPCRTR`
    Qipcrtr,
    /// `AF_SMC`
    Smc,
    /// `AF_XDP`
    Xdp,
    /// `AF_MCTP`
    Mctp,
    /// An address family not known to this crate.
    Other(u8),
}

impl AddressFamily {
    /// Alias for [`AddressFamily::Unix`]; `AF_LOCAL` and `AF_UNIX` share the
    /// same wire value.
    #[allow(non_upper_case_globals)]
    pub const Local: Self = Self::Unix;

    /// Alias for [`AddressFamily::Netlink`]; `AF_ROUTE` and `AF_NETLINK`
    /// share the same wire value.
    #[allow(non_upper_case_globals)]
    pub const Route: Self = Self::Netlink;
}

impl From<u8> for AddressFamily {
    fn from(value: u8) -> Self {
        match value {
            AF_UNSPEC => Self::Unspec,
            AF_UNIX => Self::Unix,
            AF_INET => Self::Inet,
            AF_AX25 => Self::Ax25,
            AF_IPX => Self::Ipx,
            AF_APPLETALK => Self::Appletalk,
            AF_NETROM => Self::Netrom,
            AF_BRIDGE => Self::Bridge,
            AF_ATMPVC => Self::Atmpvc,
            AF_X25 => Self::X25,
            AF_INET6 => Self::Inet6,
            AF_ROSE => Self::Rose,
            AF_DECNET => Self::Decnet,
            AF_NETBEUI => Self::Netbeui,
            AF_SECURITY => Self::Security,
            AF_KEY => Self::Key,
            AF_NETLINK => Self::Netlink,
            AF_PACKET => Self::Packet,
            AF_ASH => Self::Ash,
            AF_ECONET => Self::Econet,
            AF_ATMSVC => Self::Atmsvc,
            AF_RDS => Self::Rds,
            AF_SNA => Self::Sna,
            AF_IRDA => Self::Irda,
            AF_PPPOX => Self::Pppox,
            AF_WANPIPE => Self::Wanpipe,
            AF_LLC => Self::Llc,
            AF_IB => Self::Ib,
            AF_MPLS => Self::Mpls,
            AF_CAN => Self::Can,
            AF_TIPC => Self::Tipc,
            AF_BLUETOOTH => Self::Bluetooth,
            AF_IUCV => Self::Iucv,
            AF_RXRPC => Self::Rxrpc,
            AF_ISDN => Self::Isdn,
            AF_PHONET => Self::Phonet,
            AF_IEEE802154 => Self::Ieee802154,
            AF_CAIF => Self::Caif,
            AF_ALG => Self::Alg,
            AF_NFC => Self::Nfc,
            AF_VSOCK => Self::Vsock,
            AF_KCM => Self::Kcm,
            AF_QIPCRTR => Self::Qipcrtr,
            AF_SMC => Self::Smc,
            AF_XDP => Self::Xdp,
            AF_MCTP => Self::Mctp,
            value => Self::Other(value),
        }
    }
}

impl From<AddressFamily> for u8 {
    fn from(value: AddressFamily) -> Self {
        match value {
            AddressFamily::Unspec => AF_UNSPEC,
            AddressFamily::Unix => AF_UNIX,
            AddressFamily::Inet => AF_INET,
            AddressFamily::Ax25 => AF_AX25,
            AddressFamily::Ipx => AF_IPX,
            AddressFamily::Appletalk => AF_APPLETALK,
            AddressFamily::Netrom => AF_NETROM,
            AddressFamily::Bridge => AF_BRIDGE,
            AddressFamily::Atmpvc => AF_ATMPVC,
            AddressFamily::X25 => AF_X25,
            AddressFamily::Inet6 => AF_INET6,
            AddressFamily::Rose => AF_ROSE,
            AddressFamily::Decnet => AF_DECNET,
            AddressFamily::Netbeui => AF_NETBEUI,
            AddressFamily::Security => AF_SECURITY,
            AddressFamily::Key => AF_KEY,
            AddressFamily::Netlink => AF_NETLINK,
            AddressFamily::Packet => AF_PACKET,
            AddressFamily::Ash => AF_ASH,
            AddressFamily::Econet => AF_ECONET,
            AddressFamily::Atmsvc => AF_ATMSVC,
            AddressFamily::Rds => AF_RDS,
            AddressFamily::Sna => AF_SNA,
            AddressFamily::Irda => AF_IRDA,
            AddressFamily::Pppox => AF_PPPOX,
            AddressFamily::Wanpipe => AF_WANPIPE,
            AddressFamily::Llc => AF_LLC,
            AddressFamily::Ib => AF_IB,
            AddressFamily::Mpls => AF_MPLS,
            AddressFamily::Can => AF_CAN,
            AddressFamily::Tipc => AF_TIPC,
            AddressFamily::Bluetooth => AF_BLUETOOTH,
            AddressFamily::Iucv => AF_IUCV,
            AddressFamily::Rxrpc => AF_RXRPC,
            AddressFamily::Isdn => AF_ISDN,
            AddressFamily::Phonet => AF_PHONET,
            AddressFamily::Ieee802154 => AF_IEEE802154,
            AddressFamily::Caif => AF_CAIF,
            AddressFamily::Alg => AF_ALG,
            AddressFamily::Nfc => AF_NFC,
            AddressFamily::Vsock => AF_VSOCK,
            AddressFamily::Kcm => AF_KCM,
            AddressFamily::Qipcrtr => AF_QIPCRTR,
            AddressFamily::Smc => AF_SMC,
            AddressFamily::Xdp => AF_XDP,
            AddressFamily::Mctp => AF_MCTP,
            AddressFamily::Other(value) => value,
        }
    }
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unspec => f.write_str("unspec"),
            Self::Unix => f.write_str("unix"),
            Self::Inet => f.write_str("inet"),
            Self::Ax25 => f.write_str("ax25"),
            Self::Ipx => f.write_str("ipx"),
            Self::Appletalk => f.write_str("appletalk"),
            Self::Netrom => f.write_str("netrom"),
            Self::Bridge => f.write_str("bridge"),
            Self::Atmpvc => f.write_str("atmpvc"),
            Self::X25 => f.write_str("x25"),
            Self::Inet6 => f.write_str("inet6"),
            Self::Rose => f.write_str("rose"),
            Self::Decnet => f.write_str("decnet"),
            Self::Netbeui => f.write_str("netbeui"),
            Self::Security => f.write_str("security"),
            Self::Key => f.write_str("key"),
            Self::Netlink => f.write_str("netlink"),
            Self::Packet => f.write_str("packet"),
            Self::Ash => f.write_str("ash"),
            Self::Econet => f.write_str("econet"),
            Self::Atmsvc => f.write_str("atmsvc"),
            Self::Rds => f.write_str("rds"),
            Self::Sna => f.write_str("sna"),
            Self::Irda => f.write_str("irda"),
            Self::Pppox => f.write_str("pppox"),
            Self::Wanpipe => f.write_str("wanpipe"),
            Self::Llc => f.write_str("llc"),
            Self::Ib => f.write_str("ib"),
            Self::Mpls => f.write_str("mpls"),
            Self::Can => f.write_str("can"),
            Self::Tipc => f.write_str("tipc"),
            Self::Bluetooth => f.write_str("bluetooth"),
            Self::Iucv => f.write_str("iucv"),
            Self::Rxrpc => f.write_str("rxrpc"),
            Self::Isdn => f.write_str("isdn"),
            Self::Phonet => f.write_str("phonet"),
            Self::Ieee802154 => f.write_str("ieee802154"),
            Self::Caif => f.write_str("caif"),
            Self::Alg => f.write_str("alg"),
            Self::Nfc => f.write_str("nfc"),
            Self::Vsock => f.write_str("vsock"),
            Self::Kcm => f.write_str("kcm"),
            Self::Qipcrtr => f.write_str("qipcrtr"),
            Self::Smc => f.write_str("smc"),
            Self::Xdp => f.write_str("xdp"),
            Self::Mctp => f.write_str("mctp"),
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}

/// A socket state value as reported by sock-diag.
///
/// These values share Linux's `enum` from `net/tcp_states.h`. Unknown values
/// are retained in [`SocketState::Other`] and round-trip byte for byte.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum SocketState {
    /// A state value not known to this crate. Zero is the default value and
    /// is itself not a named Linux state.
    Other(u8),
    /// `TCP_ESTABLISHED`
    Established,
    /// `TCP_SYN_SENT`
    SynSent,
    /// `TCP_SYN_RECV`
    SynRecv,
    /// `TCP_FIN_WAIT1`
    FinWait1,
    /// `TCP_FIN_WAIT2`
    FinWait2,
    /// `TCP_TIME_WAIT`
    TimeWait,
    /// `TCP_CLOSE`
    Close,
    /// `TCP_CLOSE_WAIT`
    CloseWait,
    /// `TCP_LAST_ACK`
    LastAck,
    /// `TCP_LISTEN`
    Listen,
    /// `TCP_CLOSING`
    Closing,
    /// `TCP_NEW_SYN_RECV`
    NewSynRecv,
    /// `TCP_BOUND_INACTIVE`, a pseudo-state used by `inet_diag`
    BoundInactive,
}

impl Default for SocketState {
    fn default() -> Self {
        Self::Other(0)
    }
}

impl SocketState {
    /// Construct a state while mapping every known value to its semantic
    /// variant.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            TCP_ESTABLISHED => Self::Established,
            TCP_SYN_SENT => Self::SynSent,
            TCP_SYN_RECV => Self::SynRecv,
            TCP_FIN_WAIT1 => Self::FinWait1,
            TCP_FIN_WAIT2 => Self::FinWait2,
            TCP_TIME_WAIT => Self::TimeWait,
            TCP_CLOSE => Self::Close,
            TCP_CLOSE_WAIT => Self::CloseWait,
            TCP_LAST_ACK => Self::LastAck,
            TCP_LISTEN => Self::Listen,
            TCP_CLOSING => Self::Closing,
            TCP_NEW_SYN_RECV => Self::NewSynRecv,
            TCP_BOUND_INACTIVE => Self::BoundInactive,
            value => Self::Other(value),
        }
    }

    /// Return the byte emitted on the wire.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Established => TCP_ESTABLISHED,
            Self::SynSent => TCP_SYN_SENT,
            Self::SynRecv => TCP_SYN_RECV,
            Self::FinWait1 => TCP_FIN_WAIT1,
            Self::FinWait2 => TCP_FIN_WAIT2,
            Self::TimeWait => TCP_TIME_WAIT,
            Self::Close => TCP_CLOSE,
            Self::CloseWait => TCP_CLOSE_WAIT,
            Self::LastAck => TCP_LAST_ACK,
            Self::Listen => TCP_LISTEN,
            Self::Closing => TCP_CLOSING,
            Self::NewSynRecv => TCP_NEW_SYN_RECV,
            Self::BoundInactive => TCP_BOUND_INACTIVE,
            Self::Other(value) => value,
        }
    }
}

impl From<u8> for SocketState {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<SocketState> for u8 {
    fn from(value: SocketState) -> Self {
        value.as_u8()
    }
}

/// A socket type value from `socket(2)` / `<linux/net.h>`.
///
/// Unix-domain diagnostics use `Stream`, `Datagram`, and `SeqPacket`, while
/// other sock-diag families may report any of the remaining values. Unknown
/// values are preserved losslessly.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum SocketKind {
    /// A kind value not known to this crate. Zero is the default value and
    /// is itself not a named socket kind.
    Other(u8),
    /// `SOCK_STREAM`
    Stream,
    /// `SOCK_DGRAM`
    Datagram,
    /// `SOCK_RAW`
    Raw,
    /// `SOCK_RDM`
    Rdm,
    /// `SOCK_SEQPACKET`
    SeqPacket,
    /// `SOCK_DCCP`
    Dccp,
    /// `SOCK_PACKET`
    Packet,
}

impl Default for SocketKind {
    fn default() -> Self {
        Self::Other(0)
    }
}

impl SocketKind {
    /// Convert a raw socket kind into its named representation.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            SOCK_STREAM => Self::Stream,
            SOCK_DGRAM => Self::Datagram,
            SOCK_RAW => Self::Raw,
            SOCK_RDM => Self::Rdm,
            SOCK_SEQPACKET => Self::SeqPacket,
            6 => Self::Dccp,
            SOCK_PACKET => Self::Packet,
            value => Self::Other(value),
        }
    }

    /// Return the byte emitted on the wire.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Stream => SOCK_STREAM,
            Self::Datagram => SOCK_DGRAM,
            Self::Raw => SOCK_RAW,
            Self::Rdm => SOCK_RDM,
            Self::SeqPacket => SOCK_SEQPACKET,
            Self::Dccp => 6,
            Self::Packet => SOCK_PACKET,
            Self::Other(value) => value,
        }
    }
}

impl From<u8> for SocketKind {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<SocketKind> for u8 {
    fn from(value: SocketKind) -> Self {
        value.as_u8()
    }
}

bitflags! {
    /// The `sk_shutdown` bitmask reported by `INET_DIAG_SHUTDOWN` and
    /// `UNIX_DIAG_SHUTDOWN`.
    ///
    /// These bits are independent of the `SHUT_RD`, `SHUT_WR`, and
    /// `SHUT_RDWR` arguments accepted by `shutdown(2)`. Unknown bits are
    /// retained.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct ShutdownFlags: u8 {
        /// The receive side is shut down (`RCV_SHUTDOWN`).
        const RECEIVE = 1 << 0;
        /// The send side is shut down (`SEND_SHUTDOWN`).
        const SEND = 1 << 1;
    }
}

bitflags! {
    /// Flags encoded in the high bits of a netlink attribute type word.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    pub struct NlaFlags: u16 {
        /// `NLA_F_NESTED`: the attribute payload contains nested attributes.
        const NESTED = NLA_F_NESTED;
        /// `NLA_F_NET_BYTEORDER`: numeric values use network byte order.
        const NET_BYTE_ORDER = NLA_F_NET_BYTEORDER;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AddressFamily, NlaFlags, ShutdownFlags, SocketKind, SocketState,
    };
    use crate::constants::*;

    #[test]
    fn every_byte_round_trips() {
        for value in u8::MIN..=u8::MAX {
            let family = AddressFamily::from(value);
            assert_eq!(u8::from(family), value);
        }
    }

    #[test]
    fn aliases_and_unknown_values_are_preserved() {
        assert_eq!(AddressFamily::from(AF_UNIX), AddressFamily::Local);
        assert_eq!(AddressFamily::from(AF_NETLINK), AddressFamily::Route);
        assert_eq!(AddressFamily::Other(0xfe), AddressFamily::from(0xfe));
        assert_eq!(AddressFamily::from(0xfe).to_string(), "254");
    }

    #[test]
    fn all_linux_address_families_have_named_variants() {
        for (raw, family, name) in [
            (AF_IB, AddressFamily::Ib, "ib"),
            (AF_MPLS, AddressFamily::Mpls, "mpls"),
            (AF_NFC, AddressFamily::Nfc, "nfc"),
            (AF_VSOCK, AddressFamily::Vsock, "vsock"),
            (AF_KCM, AddressFamily::Kcm, "kcm"),
            (AF_QIPCRTR, AddressFamily::Qipcrtr, "qipcrtr"),
            (AF_SMC, AddressFamily::Smc, "smc"),
            (AF_XDP, AddressFamily::Xdp, "xdp"),
            (AF_MCTP, AddressFamily::Mctp, "mctp"),
        ] {
            assert_eq!(AddressFamily::from(raw), family);
            assert_eq!(u8::from(family), raw);
            assert_eq!(family.to_string(), name);
        }
    }

    #[test]
    fn state_and_kind_round_trip_every_byte() {
        for value in u8::MIN..=u8::MAX {
            assert_eq!(SocketState::from(value).as_u8(), value);
            assert_eq!(SocketKind::from(value).as_u8(), value);
        }
        assert_eq!(SocketState::from(255), SocketState::Other(255));
        assert_eq!(SocketKind::from(255), SocketKind::Other(255));
    }

    #[test]
    fn shutdown_retains_unknown_bits() {
        let flags = ShutdownFlags::from_bits_retain(0xff);
        assert!(flags.contains(ShutdownFlags::RECEIVE));
        assert!(flags.contains(ShutdownFlags::SEND));
        assert_eq!(flags.bits(), 0xff);
    }

    #[test]
    fn nla_flags_round_trip_both_reserved_bits() {
        let flags = NlaFlags::NESTED | NlaFlags::NET_BYTE_ORDER;
        assert_eq!(flags.bits(), 0xc000);
        assert_eq!(NlaFlags::from_bits_truncate(0xc002), flags);
    }
}
