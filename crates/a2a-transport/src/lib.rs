#![forbid(unsafe_code)]

pub use a2a_crypto::HPKE_INFO;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryDisposition {
    Deliver,
    ReturnCachedReceipt,
    RejectReplay,
}

pub fn classify_delivery(same_message: bool, same_payload: bool) -> DeliveryDisposition {
    match (same_message, same_payload) {
        (true, true) => DeliveryDisposition::ReturnCachedReceipt,
        _ => DeliveryDisposition::RejectReplay,
    }
}
