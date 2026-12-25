// SPDX-License-Identifier: MIT

mod attributes;
mod protocol;
mod request;
mod response;

pub use self::{
    attributes::{
        Groups, MemInfo, NetlinkDiagAttribute, NetlinkDiagAttributeValue,
        RingInfo, StateFlags,
    },
    protocol::NetlinkProtocol,
    request::{NetlinkRequest, ShowFlags},
    response::{NetlinkResponse, NetlinkResponseHeader},
};
pub use crate::types::{NlaFlags, SocketCookie, SocketKind, SocketState};

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
