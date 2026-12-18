// SPDX-License-Identifier: MIT

use std::fmt;

use crate::constants::*;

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
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AddressFamily;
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
}
