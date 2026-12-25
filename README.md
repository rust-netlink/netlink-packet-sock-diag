# Rust netlink packet types for the `sock_diag` subprotocol

`netlink-packet-sock-diag` provides typed Linux `sock_diag` netlink
request and response payloads without requiring callers to decode kernel
UAPI structs by hand. It focuses on the families supported by this crate
(`AF_INET`, `AF_INET6`, `AF_UNIX`, and `AF_NETLINK`) plus typed inet
`SOCK_DESTROY` requests.

This crate defines packet types only. Use it with
[`netlink-packet-core`](https://crates.io/crates/netlink-packet-core) for
netlink framing and with `netlink-sys` or another transport crate to talk
to the kernel. See [`examples/dump_ipv4.rs`](examples/dump_ipv4.rs) for a
complete socket round-trip.

## Design guarantees

- Known wire fields use named Rust types. Unknown enumeration values
  (for example `AddressFamily::Other` and `SocketState::Other`) and
  unknown flag bits are retained so packets round-trip without data loss.
- NLA type-word flags, including `NLA_F_NESTED` and
  `NLA_F_NET_BYTEORDER`, are stored in `NlaFlags` and re-emitted
  unchanged for known and unknown attributes alike.
- Parsing is direction-aware. `SOCK_DIAG_BY_FAMILY` has the same netlink
  message type for requests and responses, so `SockDiagParseContext` or
  `SockDiagMessage::parse_with_flags` supplies the direction explicitly.
- `INET_DIAG_INFO` is decoded according to the transport protocol, which
  the caller has to supply for MPTCP sockets. See
  [SCTP and MPTCP information](#sctp-and-mptcp-information).
- Public request, response, header, attribute, and value types are
  `#[non_exhaustive]`. Construct them with builders and constructors, and
  include a wildcard arm when matching those enums.
- `SockDiagMessage::Other(DefaultMessage)` preserves complete messages
  for other sock-diag families, such as packet sockets, XDP, VSOCK, and
  TIPC, and for message types outside this crate's scope.

The `rich_nlas` feature has been removed. `INET_DIAG_INFO` is always
decoded into a typed model; feature flags never alter wire semantics.

## Constructing and emitting requests

Use protocol-specific constructors and fluent builders instead of public
struct literals:

```rust
use netlink_packet_core::{
    Emitable, NetlinkHeader, NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST,
};
use netlink_packet_sock_diag::{
    inet::{
        ExtensionFlags, InetRequest, IpProtocol, SocketId, StateFlags,
    },
    SockDiagMessage,
};

let request = InetRequest::new(SocketId::v4_dump())
    .with_protocol(IpProtocol::Tcp)
    .with_extensions(ExtensionFlags::INFO | ExtensionFlags::SKMEMINFO)
    .with_states(StateFlags::ESTABLISHED | StateFlags::LISTEN);

let message = NetlinkMessage::new(
    NetlinkHeader::new(NLM_F_REQUEST | NLM_F_DUMP, 0, 0),
    SockDiagMessage::InetRequest(request).into(),
);

let mut wire = Vec::new();
message.emit(&mut wire)?;
```

`NetlinkMessage::emit` derives the netlink message type and length from
the payload. `SocketId::v4_dump` and `SocketId::v6_dump` create dump
filters. Exact queries construct `SocketIdV4` or `SocketIdV6` values with
`exact(...)` and wrap them with `SocketId::v4_exact` or
`SocketId::v6_exact`. Use the cookie returned by an earlier response, or
the explicit `SocketCookie::NO_COOKIE` sentinel.

Unix-domain dump requests use a separate builder:

```rust
use netlink_packet_sock_diag::unix::{
    ShowFlags, StateFlags, UnixRequest,
};

let request = UnixRequest::new()
    .with_state_flags(StateFlags::LISTEN)
    .with_show_flags(ShowFlags::NAME | ShowFlags::VFS | ShowFlags::RQLEN);
```

Trailing bytes after the fixed `unix_diag_req` header are retained in
`UnixRequest::remains` and re-emitted unchanged.

Netlink dump requests use a builder with a netlink protocol filter and
attribute selection:

```rust
use netlink_packet_sock_diag::netlink::{
    NetlinkProtocol, NetlinkRequest, ShowFlags,
};

let request = NetlinkRequest::new()
    .with_protocol(NetlinkProtocol::All)
    .with_show_flags(ShowFlags::MEMINFO | ShowFlags::GROUPS | ShowFlags::FLAGS);
```

Trailing bytes after the fixed `netlink_diag_req` header are retained in
`NetlinkRequest::remains` and re-emitted unchanged.

Inet requests can append typed `INET_DIAG_REQ_BYTECODE`,
`INET_DIAG_REQ_SK_BPF_STORAGES`, and `INET_DIAG_REQ_PROTOCOL` attributes
with `InetRequest::with_attributes` or `InetRequest::push_attribute`.
Unknown request attributes are retained as `DefaultNla`.

## Parsing messages

Parse complete netlink buffers with the message's `NetlinkHeader`
automatically supplying direction:

```rust
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_sock_diag::SockDiagMessage;

let packet: NetlinkMessage<SockDiagMessage> =
    NetlinkMessage::deserialize(&wire[..])?;

if let NetlinkPayload::InnerMessage(message) = packet.payload {
    match message {
        SockDiagMessage::InetRequest(request) => {
            let _family = request.family();
        }
        SockDiagMessage::InetResponse(response) => {
            let _header = &response.header;
        }
        SockDiagMessage::UnixRequest(request) => {
            let _inode = request.inode;
        }
        SockDiagMessage::UnixResponse(response) => {
            let _header = &response.header;
        }
        SockDiagMessage::NetlinkRequest(request) => {
            let _protocol = request.protocol;
        }
        SockDiagMessage::NetlinkResponse(response) => {
            let _header = &response.header;
        }
        SockDiagMessage::Other(raw) => {
            let _type = raw.message_type();
            let _payload = raw.payload();
        }
        _ => {}
    }
}
```

When only the payload is available, provide the context explicitly.
`SockDiagParseContext::default()` selects the response direction, so
request bytes can otherwise be rejected or decoded as the wrong message
kind:

```rust
use netlink_packet_sock_diag::{SockDiagMessage, SockDiagParseContext};

// `header` is the netlink header that accompanied `payload`.
let context = SockDiagParseContext::from_header(&header);
let message = SockDiagMessage::parse_with_context(payload, context)?;
```

`SockDiagMessage::parse_with_flags(payload, message_type, flags)` is a
shorter form. For non-`SOCK_DIAG_BY_FAMILY` messages or families without a
dedicated decoder, parsing succeeds with the raw bytes in
`SockDiagMessage::Other`.

### SCTP and MPTCP information

`INET_DIAG_INFO` contains `struct sctp_info` for SCTP sockets,
`struct mptcp_info` for MPTCP sockets, and `struct tcp_info` for TCP
sockets, but Linux only names the protocol (`INET_DIAG_PROTOCOL`) of raw
sockets and in notifications about destroyed sockets.

SCTP responses are recognized by their local and peer addresses
(`INET_DIAG_LOCALS` and `INET_DIAG_PEERS`), which no other protocol reports.
A dump lists each SCTP socket, followed by its associations. The latter have
their own states and timer, which the response header shows as
`SocketState::SctpAssociation` and `Timer::SctpRetransmit`.

Nothing tells MPTCP from TCP, so the caller has to remember what it asked
for, as `ss` does, and pass it to the parser. Otherwise the attribute is
decoded as `TcpInfo`.

`NetlinkMessage<SockDiagMessage>` cannot carry the protocol, so deserialize
the message as `NetlinkMessage<DefaultMessage>` first:

```rust
use netlink_packet_core::{DefaultMessage, NetlinkMessage, NetlinkPayload};
use netlink_packet_sock_diag::{
    inet::IpProtocol, SockDiagMessage, SockDiagParseContext,
};

// `wire` is the response to a request for `IpProtocol::Mptcp`.
let packet: NetlinkMessage<DefaultMessage> =
    NetlinkMessage::deserialize(&wire[..])?;

if let NetlinkPayload::InnerMessage(raw) = packet.payload {
    let context = SockDiagParseContext::from_header(&packet.header)
        .with_protocol(IpProtocol::Mptcp);
    let message = SockDiagMessage::parse_with_context(raw.payload(), context)?;

    if let SockDiagMessage::InetResponse(response) = message {
        let _token = response.mptcp_info().map(|info| info.token);
    }
}
```

## Full `TcpInfo` parsing

`inet::TcpInfo` models the complete current Linux UAPI `struct tcp_info`
(280 bytes), following the versioned-stats model
used by `netlink-packet-route`:

- A payload shorter than the current layout, such as the historical
  104-byte or 232-byte forms, is copied into a zeroed current buffer.
  Fields added after the kernel's payload therefore read as zero.
- Emission always writes the current 280-byte layout. A shorter older
  payload therefore grows to 280 bytes, with the missing tail zero-filled.
- Bytes beyond the current layout are retained in `TcpInfo::remains` and
  emitted unchanged, preserving fields from future kernels.
- Packed option, window-scale, delivery-rate, and ECN fields use named
  types while preserving every wire bit.

`inet::SctpInfo` (`struct sctp_info`, 368 bytes) and `inet::MptcpInfo`
(`struct mptcp_info`, 96 bytes) treat shorter and longer payloads the same
way.

The request and response decoders cover:

- Inet memory counters (`INET_DIAG_MEMINFO` and seven-, eight-, and
  nine-word `INET_DIAG_SKMEMINFO` layouts), `TcpInfo`, `SctpInfo`,
  `MptcpInfo`, congestion-control names, TOS, traffic class, shutdown
  flags, protocol, IPv6-only state, socket mark, and class ID.
- Modern response attributes: nested `INET_DIAG_ULP_INFO`, nested
  `INET_DIAG_SK_BPF_STORAGES`, `INET_DIAG_CGROUP_ID`, and
  `INET_DIAG_SOCKOPT`.
- Unix pathname and abstract names, VFS identity, peer inode, pending
  connections, queue lengths, memory counters, shutdown flags, and UID.
- Netlink socket memory counters (`NETLINK_DIAG_MEMINFO`), subscribed
  multicast groups (`NETLINK_DIAG_GROUPS`), ring configuration
  (`NETLINK_DIAG_RX_RING` and `NETLINK_DIAG_TX_RING`), and socket state
  flags (`NETLINK_DIAG_FLAGS`). Unknown protocol numbers and group bits
  round-trip losslessly.

Malformed variable-length names, invalid reserved fields, partial memory
counter layouts, and out-of-range text lengths are rejected.

## Destroy requests

`SockDiagDestroy` represents a typed inet `SOCK_DESTROY` request:

```rust
use netlink_packet_sock_diag::{
    inet::{InetRequest, IpProtocol, SocketId},
    SockDiagDestroy,
};

let request = InetRequest::new(SocketId::v4_dump())
    .with_protocol(IpProtocol::Tcp);
let destroy = SockDiagDestroy::new(request);
```

Deserialization requires message type `SOCK_DESTROY` and
`NLM_F_REQUEST`. Response messages, Unix requests, and unrelated message
types are rejected. Unrecognized address families remain available as the
exact payload bytes in `SockDiagDestroy::Other` without losing data or
allowing a wrapper to claim a message type different from `SOCK_DESTROY`.

## Capturing `nlmon` fixtures

Behavioral tests replay bytes captured from the Linux kernel rather than
only constructing synthetic packets. The `dev` VM runs a recent Linux
kernel and can capture with `dumpcap` on its `nlmon0` interface:

```sh
pcap=$(mktemp /tmp/sock-diag-XXXXXX.pcap)
rm -f "$pcap"
dumpcap -i nlmon0 -a duration:2 -q -w "$pcap" &
cap_pid=$!
sleep 0.3

# Generate the traffic to capture while dumpcap is running.
ss -4 -tani

wait "$cap_pid"
tshark -r "$pcap"
```

Useful traffic generators include:

- `ss -4 -tani`: current 280-byte `INET_DIAG_INFO` and nine-word
  `INET_DIAG_SKMEMINFO`.
- `ss -4 -Snai`: SCTP `INET_DIAG_INFO` of endpoints and associations.
- `ss -4 -Mnai`: MPTCP `INET_DIAG_INFO`.
- `ss -t '( dport = :65535 )'`: request bytecode filter.
- `ss -M -tan`: MPTCP `INET_DIAG_REQ_PROTOCOL`.
- `ss --bpf-maps`: nested BPF-storage request.
- `ss -xaem`: Unix name, VFS, pending connections, queues, memory, and
  shutdown attributes.
- `ss -a -f netlink -e -m`: netlink groups and memory attributes.
- `ss -tanime --cgroup --inet-sockopt`: cgroup ID and socket options.

An `nlmon` frame starts with a 16-byte link-layer pseudo-header, followed
by a standard 16-byte netlink header and the message payload. The netlink
length field at frame offset 16 includes its 16-byte header, so payload
bytes occupy offsets `32..(16 + nlmsg_len)`. Store the exact payload bytes
in the test and document the command and kernel version near the fixture.

The `dev` VM cannot natively emit layouts from historical kernels. Tests
for older `SKMEMINFO` word counts and 104/232-byte `TcpInfo` payloads
derive prefixes from current captured data and assert the documented
zero-fill and re-emission behavior.

Architecture-dependent layouts have to be captured from a kernel for that
architecture. A full-system QEMU guest is enough, while user-mode QEMU is
not because it talks to the host kernel. The big-endian
`INET_DIAG_SOCKOPT` values come from an s390x guest. The `INET_DIAG_PAD`
response comes from a riscv64 guest, since kernels with
`CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS`, such as x86_64 and s390x, omit
that attribute.

## Verification

Run tests on `dev` over the user SSH configuration:

```sh
/usr/bin/ssh -F "$HOME/.ssh/config" dev \
  'cd /home/fge/Source/netlink/netlink-packet-sock-diag && cargo test'
```

Other checks used by this repository:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo check --target s390x-unknown-linux-gnu
```

The big-endian cross-check catches configuration and layout mistakes in
code paths hidden by little-endian `nlmon` fixtures, but it only compiles
them. To run the tests on big-endian, install an s390x cross compiler and
user-mode QEMU (`gcc-s390x-linux-gnu`, `libc6-dev-s390x-cross`, and
`qemu-user` on Debian):

```sh
CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc \
CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C target-feature=+crt-static' \
CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER=qemu-s390x \
  cargo test --target s390x-unknown-linux-gnu
```

Fewer tests run there because the modules built around little-endian
captures are compiled out.
