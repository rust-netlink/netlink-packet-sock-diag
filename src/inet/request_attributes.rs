// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, EncodeErrorKind, ErrorContext, IpProtocol, Nla,
    NlaBuffer, NlasIterator, Parseable,
};

use crate::types::NlaFlags;

const INET_DIAG_REQ_NONE: u16 = 0;
const INET_DIAG_REQ_BYTECODE: u16 = 1;
const INET_DIAG_REQ_SK_BPF_STORAGES: u16 = 2;
const INET_DIAG_REQ_PROTOCOL: u16 = 3;

const SK_DIAG_BPF_STORAGE_REQ_NONE: u16 = 0;
const SK_DIAG_BPF_STORAGE_REQ_MAP_FD: u16 = 1;

/// An inet sock-diag request attribute with its NLA type-word flags.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagRequestAttribute {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// The decoded request attribute value.
    pub value: InetDiagRequestAttributeValue,
}

impl InetDiagRequestAttribute {
    /// Construct an attribute with no NLA flags.
    pub const fn new(value: InetDiagRequestAttributeValue) -> Self {
        Self {
            flags: NlaFlags::empty(),
            value,
        }
    }

    /// Set flags on the netlink attribute type word.
    pub const fn with_flags(mut self, flags: NlaFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl From<InetDiagRequestAttributeValue> for InetDiagRequestAttribute {
    fn from(value: InetDiagRequestAttributeValue) -> Self {
        Self::new(value)
    }
}

impl Default for InetDiagRequestAttribute {
    fn default() -> Self {
        Self::new(InetDiagRequestAttributeValue::default())
    }
}

/// The decoded value of an inet sock-diag request attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetDiagRequestAttributeValue {
    /// Kernel-side socket filter bytecode (`INET_DIAG_REQ_BYTECODE`).
    Bytecode(InetDiagBytecode),
    /// Socket-local BPF storage request (`INET_DIAG_REQ_SK_BPF_STORAGES`).
    BpfStorages(InetDiagBpfStorages),
    /// Extended transport protocol (`INET_DIAG_REQ_PROTOCOL`).
    Protocol(IpProtocol),
    /// An attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for InetDiagRequestAttributeValue {
    fn default() -> Self {
        Self::Other(DefaultNla::new(INET_DIAG_REQ_NONE, Vec::new()))
    }
}

impl InetDiagRequestAttributeValue {
    fn kind(&self) -> u16 {
        match self {
            Self::Bytecode(_) => INET_DIAG_REQ_BYTECODE,
            Self::BpfStorages(_) => INET_DIAG_REQ_SK_BPF_STORAGES,
            Self::Protocol(_) => INET_DIAG_REQ_PROTOCOL,
            Self::Other(attribute) => attribute.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Bytecode(bytecode) => bytecode.emit_nested(out),
            Self::BpfStorages(storages) => storages.emit_nested(out),
            Self::Protocol(protocol) => {
                append_u32(out, i32::from(*protocol) as u32);
                Ok(())
            }
            Self::Other(attribute) => attribute.emit_value(out),
        }
    }
}

impl Nla for InetDiagRequestAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_value(out)
    }

    fn kind(&self) -> u16 {
        self.value.kind() | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagRequestAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = match buf.kind_bare() {
            INET_DIAG_REQ_BYTECODE => Self::parse_bytecode(buf.value())
                .context("invalid INET_DIAG_REQ_BYTECODE value")?,
            INET_DIAG_REQ_SK_BPF_STORAGES => {
                Self::parse_bpf_storages(buf.value())
                    .context("invalid INET_DIAG_REQ_SK_BPF_STORAGES value")?
            }
            INET_DIAG_REQ_PROTOCOL => {
                let raw = parse_u32(buf.value())
                    .context("invalid INET_DIAG_REQ_PROTOCOL value")?;
                InetDiagRequestAttributeValue::Protocol(IpProtocol::from(
                    raw as i32,
                ))
            }
            _ => InetDiagRequestAttributeValue::Other(DefaultNla::new(
                buf.kind_bare(),
                buf.value().to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

impl InetDiagRequestAttribute {
    fn parse_bytecode(
        payload: &[u8],
    ) -> Result<InetDiagRequestAttributeValue, DecodeError> {
        Ok(InetDiagRequestAttributeValue::Bytecode(
            InetDiagBytecode::new(payload.to_vec())?,
        ))
    }

    fn parse_bpf_storages(
        payload: &[u8],
    ) -> Result<InetDiagRequestAttributeValue, DecodeError> {
        let mut attributes = Vec::new();
        for nla in NlasIterator::new(payload)? {
            attributes.push(
                InetDiagBpfStorageRequest::parse(&nla)
                    .context("invalid BPF storage request attribute")?,
            );
        }
        Ok(InetDiagRequestAttributeValue::BpfStorages(
            InetDiagBpfStorages { attributes },
        ))
    }
}

/// `INET_DIAG_REQ_BYTECODE` payload.
///
/// The kernel accepts a non-empty sequence of four-byte-aligned diagnostic
/// filter commands and their variable operands. The complete command stream
/// is retained verbatim.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagBytecode {
    bytes: Vec<u8>,
}

impl InetDiagBytecode {
    /// Validate and retain a diagnostic filter command stream.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DecodeError> {
        if bytes.is_empty() || bytes.len() % 4 != 0 {
            return Err(DecodeError::from(format!(
                "invalid inet diagnostic bytecode length {}: must be a \
                 non-zero multiple of 4",
                bytes.len()
            )));
        }
        Ok(Self { bytes })
    }

    /// Return the exact bytecode bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the value and return the exact bytecode bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl Default for InetDiagBytecode {
    fn default() -> Self {
        // One four-byte INET_DIAG_BC_NOP command with `yes` pointing to the
        // end of the program.
        Self {
            bytes: vec![0, 4, 0, 0],
        }
    }
}

impl Emitable for InetDiagBytecode {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.bytes.is_empty() || self.bytes.len() % 4 != 0 {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "inet diagnostic bytecode must be a non-zero multiple of 4",
            ));
        }
        append_bytes(out, &self.bytes);
        Ok(())
    }
}

/// Decoded `INET_DIAG_REQ_SK_BPF_STORAGES` nested payload.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct InetDiagBpfStorages {
    /// Map descriptors or unknown nested attributes.
    pub attributes: Vec<InetDiagBpfStorageRequest>,
}

impl InetDiagBpfStorages {
    /// Construct a storage request from its nested attributes.
    pub fn new(attributes: Vec<InetDiagBpfStorageRequest>) -> Self {
        Self { attributes }
    }
}

impl Emitable for InetDiagBpfStorages {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

/// One nested attribute in `INET_DIAG_REQ_SK_BPF_STORAGES`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct InetDiagBpfStorageRequest {
    /// Flags from the high bits of the netlink attribute type word.
    pub flags: NlaFlags,
    /// The decoded storage request attribute.
    pub value: InetDiagBpfStorageRequestValue,
}

impl InetDiagBpfStorageRequest {
    /// Construct a nested attribute with no NLA flags.
    pub const fn new(value: InetDiagBpfStorageRequestValue) -> Self {
        Self {
            flags: NlaFlags::empty(),
            value,
        }
    }

    /// Set flags on the netlink attribute type word.
    pub const fn with_flags(mut self, flags: NlaFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl From<InetDiagBpfStorageRequestValue> for InetDiagBpfStorageRequest {
    fn from(value: InetDiagBpfStorageRequestValue) -> Self {
        Self::new(value)
    }
}

impl Default for InetDiagBpfStorageRequest {
    fn default() -> Self {
        Self::new(InetDiagBpfStorageRequestValue::default())
    }
}

/// Value of one nested BPF storage request attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InetDiagBpfStorageRequestValue {
    /// An open `BPF_MAP_TYPE_SK_STORAGE` descriptor.
    MapFd(i32),
    /// A nested attribute not known to this crate.
    Other(DefaultNla),
}

impl Default for InetDiagBpfStorageRequestValue {
    fn default() -> Self {
        Self::Other(DefaultNla::new(SK_DIAG_BPF_STORAGE_REQ_NONE, Vec::new()))
    }
}

impl Nla for InetDiagBpfStorageRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match &self.value {
            InetDiagBpfStorageRequestValue::MapFd(map_fd) => {
                append_u32(out, *map_fd as u32);
                Ok(())
            }
            InetDiagBpfStorageRequestValue::Other(attribute) => {
                attribute.emit_value(out)
            }
        }
    }

    fn kind(&self) -> u16 {
        let kind = match &self.value {
            InetDiagBpfStorageRequestValue::MapFd(_) => {
                SK_DIAG_BPF_STORAGE_REQ_MAP_FD
            }
            InetDiagBpfStorageRequestValue::Other(attribute) => {
                attribute.kind()
            }
        };
        kind | self.flags.bits()
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDiagBpfStorageRequest {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let flags = NlaFlags::from_bits_truncate(buf.kind());
        let value = match buf.kind_bare() {
            SK_DIAG_BPF_STORAGE_REQ_MAP_FD => {
                let raw = parse_u32(buf.value())
                    .context("invalid SK_DIAG_BPF_STORAGE_REQ_MAP_FD")?;
                InetDiagBpfStorageRequestValue::MapFd(raw as i32)
            }
            _ => InetDiagBpfStorageRequestValue::Other(DefaultNla::new(
                buf.kind_bare(),
                buf.value().to_vec(),
            )),
        };
        Ok(Self { flags, value })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DefaultNla, Nla, NlaBuffer, Parseable};

    use super::{
        InetDiagBpfStorageRequestValue, InetDiagRequestAttribute,
        InetDiagRequestAttributeValue,
    };
    use crate::{types::NlaFlags, IpProtocol};

    /// Frame `value` with an NLA header in the target byte order.
    fn raw_nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        DefaultNla::new(kind, value.to_vec())
            .emit(&mut raw)
            .unwrap();
        raw
    }

    #[test]
    fn nested_bpf_map_fd_round_trips_with_flags() {
        let raw = raw_nla(0x8002, &raw_nla(1, &42i32.to_ne_bytes()));
        let buffer = NlaBuffer::new(&raw).unwrap();
        let attribute = InetDiagRequestAttribute::parse(&buffer).unwrap();
        assert_eq!(attribute.flags, NlaFlags::NESTED);
        let InetDiagRequestAttributeValue::BpfStorages(storages) =
            &attribute.value
        else {
            panic!("expected BPF storage request");
        };
        assert_eq!(storages.attributes.len(), 1);
        assert_eq!(
            storages.attributes[0].value,
            InetDiagBpfStorageRequestValue::MapFd(42)
        );

        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }

    #[test]
    fn full_u32_protocol_is_preserved_losslessly() {
        let raw = raw_nla(3, &[0xff; 4]);
        let buffer = NlaBuffer::new(&raw).unwrap();
        let attribute = InetDiagRequestAttribute::parse(&buffer).unwrap();
        assert_eq!(
            attribute.value,
            InetDiagRequestAttributeValue::Protocol(IpProtocol::Other(-1))
        );

        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}
