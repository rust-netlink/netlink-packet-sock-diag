# Remaining API and protocol work

## Wire coverage

- Parse protocol-specific `INET_DIAG_INFO` payloads for SCTP and MPTCP.
  They are currently decoded as `TcpInfo`, because response attributes do
  not carry enough protocol context to select `sctp_info` or `mptcp_info`
  without a caller-supplied protocol or another API design decision.
- Decide whether dedicated modules are needed for other sock-diag families
  (`AF_PACKET`, `AF_XDP`, `AF_VSOCK`, `AF_NETLINK`, and `AF_TIPC`). They
  currently round-trip through `SockDiagMessage::Other`.
## API consistency

- Decide whether to rename `UnixDiagAttributeValue::ReceiveQueueLength`
  to `RqLen`, matching `UNIX_DIAG_RQLEN` and the state-dependent meaning
  of `UnixDiagRqLen`.

## Verification and release work

- Run the endian-aware `INET_DIAG_SOCKOPT` test on a real big-endian Linux
  target or full-system emulator. The current
  `s390x-unknown-linux-gnu` check verifies compilation only. If practical,
  also capture `INET_DIAG_PAD`, which x86_64 kernels omit under
  `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS`.
- Choose the next release version and date, promote the `[Unreleased]`
  `CHANGELOG` section to a release heading, and tag/publish it.
