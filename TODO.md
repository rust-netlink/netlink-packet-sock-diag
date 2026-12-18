# API and protocol TODO

## Status

No open items remain from the typed-wire and protocol-coverage migration.

## Resolved decisions

- Other sock-diag families such as packet, XDP, VSOCK, netlink, and TIPC
  remain opaque `SockDiagMessage::Other` values. Their complete payloads
  round-trip without loss, and adding dedicated modules requires a
  concrete consumer need.
- The `rich_nlas` feature was removed. `INET_DIAG_INFO` always uses the
  typed full-parsing path.
- `TcpInfo` models the current 280-byte Linux UAPI layout. Shorter
  payloads from older kernels load into a zero-filled buffer, so fields
  absent from the old payload read as zero and emission writes the full
  current layout. Bytes beyond the known layout remain in `remains`.
- Compatibility aliases were not retained for the renamed attribute,
  field, and helper APIs. The migration is explicitly part of the
  pre-1.0 API-break series.
- Packed `TcpInfo` bitfields follow the target C ABI while retaining the
  exact wire bytes and words.
- Current nine-word `SKMEMINFO`, Unix memory, and 280-byte `TcpInfo`
  fixtures come from Linux 7.3.9 `nlmon` captures. Historical seven- and
  eight-word memory payloads and 104/232-byte `TcpInfo` payloads are
  tested as transparent prefixes of those captured payloads because the
  `dev` VM cannot emit historical kernel layouts.

## Verification

- `cargo test`
- `cargo clippy --all-targets -- -D warnings`
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`
- `cargo check --target s390x-unknown-linux-gnu`

All checks pass on `dev` over SSH, and `cargo fmt --all -- --check` passes.
