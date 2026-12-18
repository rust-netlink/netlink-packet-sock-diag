# API and protocol TODO

## Design decisions needed

- Make `InetRequest` and `InetResponseHeader` represent address family
  invariants instead of storing an untyped `u8` alongside `SocketId`
  addresses. A caller can currently emit `AF_INET` with IPv6 addresses, or
  `AF_INET6` with IPv4 addresses, and decoding silently truncates the
  mismatched address.
- Introduce typed protocol, socket state, and socket kind representations,
  following `netlink-packet-route`'s
  `AddressFamily`/non-exhaustive enum style. Preserve unknown values as
  `Other(u8)` so newer kernel values round-trip.
- Add `#[non_exhaustive]` and `Default`/builder APIs across public request,
  header, response, attribute, and value types. Adding `#[non_exhaustive]`
  now would disable the public struct literals currently used to construct
  most requests, so constructors must be designed first.
- Replace `SmallVec<[Nla; 8]>` in the public `InetResponse` and
  `UnixResponse` fields with `Vec`, as `netlink-packet-route` does. This is
  an API and dependency break that should be coordinated with the other
  naming changes.
- Rename generic `Nla` enums and `nlas` fields to protocol-specific names
  such as `InetDiagAttribute`/`UnixDiagAttribute` and `attributes`, and
  normalize inconsistent helpers such as
  `number_of_pending_connection`. Define whether compatibility aliases are
  required.
- Rework `SockDiagDestroy` around an explicit request enum or fallible
  constructor. It still accepts response messages and arbitrary message
  types, even though current kernels implement `SOCK_DESTROY` only for
  inet handlers.
- Replace or supplement `ParseableParametrized<[u8], u16>` with a
  direction-aware parse context. Message type alone cannot distinguish
  `SOCK_DIAG_BY_FAMILY` requests from responses; `NetlinkDeserializable`
  uses `NLM_F_REQUEST`, while direct calls to `parse_with_param` default to
  responses.
- Reconsider `SocketId::new_v4` and `new_v6`: they initialize cookies to
  zero, which is suitable for dumps, while exact queries need the captured
  cookie or the `[0xff; 8]` no-cookie sentinel. Add explicit dump,
  no-cookie, and exact-query constructors.

## Wire-format compatibility

- Model `INET_DIAG_SKMEMINFO` field counts per kernel era. Older kernels
  omit `backlog` and `drops`, while higher-level `MemInfo` currently
  requires all nine words and rejects shorter attributes.
- Rework the `rich_nlas` `TcpInfo` representation. The fixed buffer models
  the historical 232-byte prefix, while current Linux UAPI is larger (280
  bytes including newer fields), so trailing bytes are dropped and older
  shorter attributes are rejected. Preserve variable trailing data as
  `netlink-packet-route` does for versioned layouts, and document that
  feature flags must not silently change wire semantics.
- Preserve and decode request NLAs appended after the fixed
  `inet_diag_req_v2` header, including `INET_DIAG_REQ_BYTECODE`,
  `INET_DIAG_REQ_SK_BPF_STORAGES`, and `INET_DIAG_REQ_PROTOCOL`. The
  request `pad` byte is also `sdiag_raw_protocol` for raw sockets.
- Add typed support and constants for current `INET_DIAG_*` attributes
  currently preserved only as `DefaultNla`, notably `INET_DIAG_ULP_INFO`,
  `INET_DIAG_SK_BPF_STORAGES`, `INET_DIAG_CGROUP_ID`, and
  `INET_DIAG_SOCKOPT`. Existing captures show the latter two in ordinary
  socket replies.
- Decide whether to add modules for other kernel sock-diag families such
  as packet sockets, XDP, VSOCK, netlink, and TIPC, or document that they
  remain opaque `SockDiagMessage::Other` values.
- Rename or document the raw `unix::nlas::MemInfo::max_datagram_size`
  field. It stores `sk_sndbuf`; the response helper subtracts the 32-byte
  datagram overhead, so retaining the field name is misleading.
- Preserve `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER` flags for known
  attributes as well as unknown ones. Known `Nla::kind()` implementations
  currently return bare kinds and would drop flag bits on re-emission.
- Validate variable-length text payloads before emission, including
  embedded NUL bytes in Unix pathnames and congestion-control names.

## Documentation and coverage

- Expand `README.md` with message construction, parsing, feature-flag
  behavior, and `nlmon` capture guidance. Public types and fields also need
  rustdoc coverage.
- Correct API documentation that describes Unix responses as IPv4/IPv6 or
  lists impossible Unix socket kinds, and document queue and memory fields
  with their exact kernel semantics.
- Add external-style compile tests that construct and match every public
  request, response, attribute, and message type after the
  `#[non_exhaustive]` migration.
- Add real-capture coverage for `INET_DIAG_SKMEMINFO`, legacy and current
  `INET_DIAG_INFO` sizes, request filter attributes, Unix VFS and
  pending-connection attributes, and newer `INET_DIAG_*` attributes.
- Run a supported cross-target build check so the little-endian fixture
  guards cannot hide big-endian compilation regressions.
