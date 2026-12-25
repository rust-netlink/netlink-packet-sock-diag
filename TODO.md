# Remaining API and protocol work

## Wire coverage

- Decide whether dedicated modules are needed for other sock-diag families
  (`AF_PACKET`, `AF_XDP`, `AF_VSOCK`, `AF_NETLINK`, and `AF_TIPC`). They
  currently round-trip through `SockDiagMessage::Other`.

## Release work

- Choose the next release version and date, promote the `[Unreleased]`
  `CHANGELOG` section to a release heading, and tag/publish it.
