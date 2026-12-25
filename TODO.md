# Remaining API and protocol work

## Wire coverage

- Parse `INET_DIAG_INFO` payloads of MPTCP sockets as `mptcp_info` when
  `SockDiagParseContext` names the protocol. They are currently decoded as
  `TcpInfo`.
- Decide how `InetResponseHeader` should expose the state and timer of SCTP
  associations. Linux fills them with SCTP values, which are currently read
  with the TCP numbering: an established association has the state
  `SynRecv`, and its retransmission timer is a `Timer::Probe`.
- Decide whether dedicated modules are needed for other sock-diag families
  (`AF_PACKET`, `AF_XDP`, `AF_VSOCK`, `AF_NETLINK`, and `AF_TIPC`). They
  currently round-trip through `SockDiagMessage::Other`.

## Release work

- Choose the next release version and date, promote the `[Unreleased]`
  `CHANGELOG` section to a release heading, and tag/publish it.
