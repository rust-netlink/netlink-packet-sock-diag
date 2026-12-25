// SPDX-License-Identifier: MIT

// Work around a rustc false positive in zerocopy-derived packed structs.
#![allow(uncommon_codepoints)]
#![warn(missing_docs)]

//! Packet types for the Linux `sock_diag` netlink protocol.
//!
//! This crate parses and emits `SOCK_DIAG_BY_FAMILY` requests and responses
//! for INET, Unix-domain, and netlink sockets, plus typed inet
//! `SOCK_DESTROY` requests. Other sock-diag address families are preserved
//! opaquely in [`SockDiagMessage::Other`] so callers can inspect their raw
//! [`netlink_packet_core::DefaultMessage`] bytes without losing data.
//!
//! Every known wire field is represented by a typed Rust value that
//! preserves unknown enumeration values and flag bits. Parsing is
//! direction-aware through [`SockDiagParseContext`]; use
//! [`SockDiagMessage::parse_with_flags`] when a netlink header is
//! available. Decoding MPTCP information also needs the transport protocol,
//! see [`SockDiagParseContext::with_protocol`].

/// INET and INET6 socket diagnostic messages.
pub mod inet;
/// Combined sock-diag message parsing and socket destruction.
pub mod message;
/// Netlink socket diagnostic messages.
pub mod netlink;
/// Shared lossless wire types and flag bitmasks.
pub mod types;
/// Unix-domain socket diagnostic messages.
pub mod unix;

#[cfg(all(test, not(target_endian = "big")))]
mod tests;

pub use self::{
    message::{
        SockDiagDestroy, SockDiagDirection, SockDiagMessage,
        SockDiagParseContext,
    },
    types::{
        AddressFamily, NlaFlags, ShutdownFlags, SocketCookie, SocketKind,
        SocketState,
    },
};
pub use netlink_packet_core::IpProtocol;
