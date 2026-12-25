// SPDX-License-Identifier: MIT

use std::fmt;

const NETLINK_ROUTE: u8 = 0;
const NETLINK_UNUSED: u8 = 1;
const NETLINK_USERSOCK: u8 = 2;
const NETLINK_FIREWALL: u8 = 3;
const NETLINK_SOCK_DIAG: u8 = 4;
const NETLINK_NFLOG: u8 = 5;
const NETLINK_XFRM: u8 = 6;
const NETLINK_SELINUX: u8 = 7;
const NETLINK_ISCSI: u8 = 8;
const NETLINK_AUDIT: u8 = 9;
const NETLINK_FIB_LOOKUP: u8 = 10;
const NETLINK_CONNECTOR: u8 = 11;
const NETLINK_NETFILTER: u8 = 12;
const NETLINK_IP6_FW: u8 = 13;
const NETLINK_DNRTMSG: u8 = 14;
const NETLINK_KOBJECT_UEVENT: u8 = 15;
const NETLINK_GENERIC: u8 = 16;
const NETLINK_SCSITRANSPORT: u8 = 18;
const NETLINK_ECRYPTFS: u8 = 19;
const NETLINK_RDMA: u8 = 20;
const NETLINK_CRYPTO: u8 = 21;
const NETLINK_SMC: u8 = 22;
const NDIAG_PROTO_ALL: u8 = 255;

/// A netlink protocol number from `<linux/netlink.h>`.
///
/// Values not known to this crate are preserved in
/// [`NetlinkProtocol::Other`] so packets round-trip without losing data.
/// [`NetlinkProtocol::All`] is the special `NDIAG_PROTO_ALL` value used by
/// dump requests to query every netlink protocol.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum NetlinkProtocol {
    /// `NETLINK_ROUTE`
    #[default]
    Route,
    /// `NETLINK_UNUSED`
    Unused,
    /// `NETLINK_USERSOCK`
    Usersock,
    /// `NETLINK_FIREWALL`
    Firewall,
    /// `NETLINK_SOCK_DIAG` (also `NETLINK_INET_DIAG`)
    SockDiag,
    /// `NETLINK_NFLOG`
    Nflog,
    /// `NETLINK_XFRM`
    Xfrm,
    /// `NETLINK_SELINUX`
    Selinux,
    /// `NETLINK_ISCSI`
    Iscsi,
    /// `NETLINK_AUDIT`
    Audit,
    /// `NETLINK_FIB_LOOKUP`
    FibLookup,
    /// `NETLINK_CONNECTOR`
    Connector,
    /// `NETLINK_NETFILTER`
    Netfilter,
    /// `NETLINK_IP6_FW`
    Ip6Fw,
    /// `NETLINK_DNRTMSG`
    Dnrtmsg,
    /// `NETLINK_KOBJECT_UEVENT`
    KobjectUevent,
    /// `NETLINK_GENERIC`
    Generic,
    /// `NETLINK_SCSITRANSPORT`
    Scsitransport,
    /// `NETLINK_ECRYPTFS`
    Ecryptfs,
    /// `NETLINK_RDMA`
    Rdma,
    /// `NETLINK_CRYPTO`
    Crypto,
    /// `NETLINK_SMC`
    Smc,
    /// `NDIAG_PROTO_ALL`: query every netlink protocol in a dump request.
    All,
    /// A netlink protocol number not known to this crate.
    Other(u8),
}

impl NetlinkProtocol {
    /// Convert a raw netlink protocol byte into its named representation.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            NETLINK_ROUTE => Self::Route,
            NETLINK_UNUSED => Self::Unused,
            NETLINK_USERSOCK => Self::Usersock,
            NETLINK_FIREWALL => Self::Firewall,
            NETLINK_SOCK_DIAG => Self::SockDiag,
            NETLINK_NFLOG => Self::Nflog,
            NETLINK_XFRM => Self::Xfrm,
            NETLINK_SELINUX => Self::Selinux,
            NETLINK_ISCSI => Self::Iscsi,
            NETLINK_AUDIT => Self::Audit,
            NETLINK_FIB_LOOKUP => Self::FibLookup,
            NETLINK_CONNECTOR => Self::Connector,
            NETLINK_NETFILTER => Self::Netfilter,
            NETLINK_IP6_FW => Self::Ip6Fw,
            NETLINK_DNRTMSG => Self::Dnrtmsg,
            NETLINK_KOBJECT_UEVENT => Self::KobjectUevent,
            NETLINK_GENERIC => Self::Generic,
            NETLINK_SCSITRANSPORT => Self::Scsitransport,
            NETLINK_ECRYPTFS => Self::Ecryptfs,
            NETLINK_RDMA => Self::Rdma,
            NETLINK_CRYPTO => Self::Crypto,
            NETLINK_SMC => Self::Smc,
            NDIAG_PROTO_ALL => Self::All,
            value => Self::Other(value),
        }
    }

    /// Return the byte emitted on the wire.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Route => NETLINK_ROUTE,
            Self::Unused => NETLINK_UNUSED,
            Self::Usersock => NETLINK_USERSOCK,
            Self::Firewall => NETLINK_FIREWALL,
            Self::SockDiag => NETLINK_SOCK_DIAG,
            Self::Nflog => NETLINK_NFLOG,
            Self::Xfrm => NETLINK_XFRM,
            Self::Selinux => NETLINK_SELINUX,
            Self::Iscsi => NETLINK_ISCSI,
            Self::Audit => NETLINK_AUDIT,
            Self::FibLookup => NETLINK_FIB_LOOKUP,
            Self::Connector => NETLINK_CONNECTOR,
            Self::Netfilter => NETLINK_NETFILTER,
            Self::Ip6Fw => NETLINK_IP6_FW,
            Self::Dnrtmsg => NETLINK_DNRTMSG,
            Self::KobjectUevent => NETLINK_KOBJECT_UEVENT,
            Self::Generic => NETLINK_GENERIC,
            Self::Scsitransport => NETLINK_SCSITRANSPORT,
            Self::Ecryptfs => NETLINK_ECRYPTFS,
            Self::Rdma => NETLINK_RDMA,
            Self::Crypto => NETLINK_CRYPTO,
            Self::Smc => NETLINK_SMC,
            Self::All => NDIAG_PROTO_ALL,
            Self::Other(value) => value,
        }
    }
}

impl From<u8> for NetlinkProtocol {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<NetlinkProtocol> for u8 {
    fn from(value: NetlinkProtocol) -> Self {
        value.as_u8()
    }
}

impl fmt::Display for NetlinkProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Route => f.write_str("route"),
            Self::Unused => f.write_str("unused"),
            Self::Usersock => f.write_str("usersock"),
            Self::Firewall => f.write_str("firewall"),
            Self::SockDiag => f.write_str("sock-diag"),
            Self::Nflog => f.write_str("nflog"),
            Self::Xfrm => f.write_str("xfrm"),
            Self::Selinux => f.write_str("selinux"),
            Self::Iscsi => f.write_str("iscsi"),
            Self::Audit => f.write_str("audit"),
            Self::FibLookup => f.write_str("fib-lookup"),
            Self::Connector => f.write_str("connector"),
            Self::Netfilter => f.write_str("netfilter"),
            Self::Ip6Fw => f.write_str("ip6-fw"),
            Self::Dnrtmsg => f.write_str("dnrtmsg"),
            Self::KobjectUevent => f.write_str("kobject-uevent"),
            Self::Generic => f.write_str("generic"),
            Self::Scsitransport => f.write_str("scsitransport"),
            Self::Ecryptfs => f.write_str("ecryptfs"),
            Self::Rdma => f.write_str("rdma"),
            Self::Crypto => f.write_str("crypto"),
            Self::Smc => f.write_str("smc"),
            Self::All => f.write_str("all"),
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}
