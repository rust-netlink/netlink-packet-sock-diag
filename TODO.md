# Remaining API and protocol work

## Wire coverage

- Decode the known `INET_DIAG_*` attributes that are still represented only
  as `DefaultNla`: `INET_DIAG_VEGASINFO`, `INET_DIAG_DCTCPINFO`,
  `INET_DIAG_BBRINFO`, `INET_DIAG_LOCALS`, `INET_DIAG_PEERS`,
  `INET_DIAG_PAD`, and `INET_DIAG_MD5SIG`. Preserve unknown trailing
  fields and add kernel-capture tests where the current kernel emits them.
- Decode the nested payloads inside `INET_ULP_INFO_TLS` and
  `INET_ULP_INFO_MPTCP`. They are currently retained losslessly as
  `InetUlpTlsInfo` and `InetUlpMptcpInfo` byte wrappers.
- Decide whether dedicated modules are needed for other sock-diag families
  (`AF_PACKET`, `AF_XDP`, `AF_VSOCK`, `AF_NETLINK`, and `AF_TIPC`). They
  currently round-trip through `SockDiagMessage::Other`.
- Redesign `SockDiagDestroy::Other(DefaultMessage)` so external callers
  cannot embed a different netlink message type in a wrapper whose
  `NetlinkMessagePayload::message_type()` is always `SOCK_DESTROY`.

## API consistency

- Choose one canonical public path for wire-value types. The
  `inet::attributes`, `inet::request_attributes`, `inet::tcp_info`, and
  `unix::attributes` modules are public while many of their items are also
  re-exported at the family root; `netlink-packet-route` keeps its
  attribute submodules private and re-exports types at the family root.
- Re-export the remaining wire-value types from family roots if the
  submodules remain public. `LegacyMemInfo`, `MemInfo`, `UnixDiagName`,
  `UnixDiagRqLen`, `Vfs`, and the Unix `MemInfo` are currently reachable
  only through their submodules.
- Add a public `SOCK_DCCP` constant and use it instead of the literal `6`
  in `SocketKind`.
- Add semantic constructors or builders for packed `TcpDeliveryRateFlags`
  and `TcpEcnOptions` fields, and consider an `interface_id()` accessor on
  `SocketId`.
- Consider renaming `UnixDiagAttributeValue::ReceiveQueueLength` to
  `RqLen`, matching `UNIX_DIAG_RQLEN` and the state-dependent meaning of
  `UnixDiagRqLen`.

## Verification and release work

- Run the endian-aware `INET_DIAG_SOCKOPT` test on a real big-endian Linux
  target or emulator. The current `s390x-unknown-linux-gnu` check verifies
  compilation only.
- Add nlmon-capture tests for less common response attributes such as
  nested BPF storage responses, TLS ULP data, and MPTCP ULP data.
- Update `CHANGELOG` and prepare release notes for the accumulated pre-1.0
  API breaks.
