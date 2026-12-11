use crate::codec::MAX_ENVELOPE_BYTES;
use a2a_protocol::{parse_strict_ijson, Envelope, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket {
    pub destination_org_id: String,
    pub wire: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct BlindRelay;

impl BlindRelay {
    pub fn route(&self, wire: &[u8]) -> Result<RelayPacket, ErrorCode> {
        if wire.len() > MAX_ENVELOPE_BYTES {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }
        let value = parse_strict_ijson(wire).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let envelope: Envelope =
            serde_json::from_value(value).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        Ok(RelayPacket {
            destination_org_id: envelope.recipient.org_id,
            wire: wire.to_vec(),
        })
    }
}
