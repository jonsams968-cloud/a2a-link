use a2a_crypto::hpke_generate_keypair;
use a2a_protocol::{
    EncryptedPayload, EndpointRef, Envelope, ErrorCode, Hop, HpkeEncryption, IdentityChain,
    Signature, SPEC_VERSION,
};
use a2a_transport::{
    decode_envelope, encode_envelope, flush_outbox, open_envelope, seal_and_sign_envelope,
    send_envelope, BlindRelay, DeliveryCache, EncryptedOutbox, MAX_ENVELOPE_BYTES,
};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const NOW: &str = "2026-12-11T10:00:00Z";

fn fixture(
    signing_key: &SigningKey,
    recipient_public_key: &[u8],
    message_id: &str,
    nonce: &str,
    idempotency_key: &str,
    plaintext: &[u8],
) -> Envelope {
    let envelope = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: "019b8a10-0000-7000-8000-000000000001".into(),
        constitution_hash: "sha256:constitution".into(),
        message_id: message_id.into(),
        message_type: "task.offer".into(),
        trace_id: "trace-1".into(),
        causation_id: None,
        parent_envelope_hash: None,
        sender: IdentityChain {
            org_id: "org-a".into(),
            principal_id: "human-a".into(),
            harness_id: "harness-a".into(),
            instance_id: "instance-a".into(),
            key_epoch: 1,
        },
        recipient: EndpointRef {
            org_id: "org-b".into(),
            harness_id: "harness-b".into(),
            instance_id: "instance-b".into(),
        },
        issued_at: "2026-12-11T09:59:00Z".into(),
        expires_at: "2026-12-11T10:05:00Z".into(),
        deadline: "2026-12-11T10:04:00Z".into(),
        nonce: nonce.into(),
        idempotency_key: idempotency_key.into(),
        hop: Hop {
            remaining: 4,
            path_hash: vec![],
        },
        capability_id: None,
        payload: EncryptedPayload {
            media_type: String::new(),
            encryption: HpkeEncryption {
                algorithm: String::new(),
                suite: String::new(),
                recipient_key_id: "recipient-key".into(),
                encapsulated_key: String::new(),
                aad_hash: String::new(),
            },
            ciphertext: String::new(),
            plaintext_hash: String::new(),
        },
        critical_extensions: vec![],
        signature: Signature {
            key_id: String::new(),
            algorithm: String::new(),
            value: String::new(),
        },
    };
    seal_and_sign_envelope(
        envelope,
        plaintext,
        recipient_public_key,
        signing_key,
        "sender-key",
    )
    .unwrap()
}

#[test]
fn codec_enforces_strict_json_signature_expiry_and_hpke_hashes() {
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-1",
        "nonce-1",
        "idem-1",
        br#"{"operation":"read"}"#,
    );
    let wire = encode_envelope(&envelope).unwrap();
    let decoded = decode_envelope(&wire, &signing_key.verifying_key(), NOW).unwrap();
    assert_eq!(
        open_envelope(&decoded, &recipient.private_key).unwrap(),
        br#"{"operation":"read"}"#
    );

    let mut tampered = envelope.clone();
    tampered.recipient.instance_id = "attacker".into();
    let tampered_wire = encode_envelope(&tampered).unwrap();
    assert_eq!(
        decode_envelope(&tampered_wire, &signing_key.verifying_key(), NOW),
        Err(ErrorCode::EnvInvalidSignature)
    );

    let mut unknown_extension = envelope.clone();
    unknown_extension.critical_extensions = vec!["example.unknown".into()];
    let unknown_extension = seal_and_sign_envelope(
        unknown_extension,
        br#"{"operation":"read"}"#,
        &recipient.public_key,
        &signing_key,
        "sender-key",
    )
    .unwrap();
    assert_eq!(
        decode_envelope(
            &encode_envelope(&unknown_extension).unwrap(),
            &signing_key.verifying_key(),
            NOW,
        ),
        Err(ErrorCode::EnvPayloadInvalid)
    );

    let mut expired = envelope.clone();
    expired.expires_at = "2026-12-11T09:59:59Z".into();
    let expired = seal_and_sign_envelope(
        expired,
        br#"{"operation":"read"}"#,
        &recipient.public_key,
        &signing_key,
        "sender-key",
    )
    .unwrap();
    assert_eq!(
        decode_envelope(
            &encode_envelope(&expired).unwrap(),
            &signing_key.verifying_key(),
            NOW,
        ),
        Err(ErrorCode::EnvExpired)
    );

    let mut bad_aad = envelope.clone();
    bad_aad.payload.encryption.aad_hash = "sha256:forged".into();
    assert_eq!(
        open_envelope(&bad_aad, &recipient.private_key),
        Err(ErrorCode::EnvPayloadInvalid)
    );
    let mut bad_plaintext_hash = envelope;
    bad_plaintext_hash.payload.plaintext_hash = "sha256:forged".into();
    assert_eq!(
        open_envelope(&bad_plaintext_hash, &recipient.private_key),
        Err(ErrorCode::EnvPayloadInvalid)
    );

    assert_eq!(
        decode_envelope(
            &vec![b' '; MAX_ENVELOPE_BYTES + 1],
            &signing_key.verifying_key(),
            NOW
        ),
        Err(ErrorCode::EnvPayloadTooLarge)
    );
    let duplicate_key = br#"{"message_id":"one","message_id":"two"}"#;
    assert_eq!(
        decode_envelope(duplicate_key, &signing_key.verifying_key(), NOW),
        Err(ErrorCode::EnvPayloadInvalid)
    );
}

#[test]
fn v10_delivery_returns_original_receipt_and_rejects_conflicts_and_replays() {
    let signing_key = SigningKey::from_bytes(&[8; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-1",
        "nonce-1",
        "idem-1",
        b"payload-one",
    );
    let wire = encode_envelope(&envelope).unwrap();
    let mut cache = DeliveryCache::default();
    let first = cache
        .deliver(
            &wire,
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| "receipt-original".into(),
        )
        .unwrap();
    let duplicate = cache
        .deliver(
            &wire,
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| panic!("duplicate must not execute the handler"),
        )
        .unwrap();
    assert!(!first.cached);
    assert!(duplicate.cached);
    assert_eq!(duplicate.result, "receipt-original");

    let conflict = fixture(
        &signing_key,
        &recipient.public_key,
        "message-2",
        "nonce-2",
        "idem-1",
        b"payload-two",
    );
    assert_eq!(
        cache.deliver(
            &encode_envelope(&conflict).unwrap(),
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| "must-not-run".into(),
        ),
        Err(ErrorCode::EnvIdempotencyConflict)
    );

    let replay = fixture(
        &signing_key,
        &recipient.public_key,
        "message-3",
        "nonce-1",
        "idem-3",
        b"payload-three",
    );
    assert_eq!(
        cache.deliver(
            &encode_envelope(&replay).unwrap(),
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| "must-not-run".into(),
        ),
        Err(ErrorCode::EnvReplayDetected)
    );
}

#[test]
fn relay_routes_only_by_header_and_preserves_ciphertext() {
    let signing_key = SigningKey::from_bytes(&[9; 32]);
    let recipient = hpke_generate_keypair();
    let secret = br#"{"secret":"relay-cannot-read-this"}"#;
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-1",
        "nonce-1",
        "idem-1",
        secret,
    );
    let wire = encode_envelope(&envelope).unwrap();
    let packet = BlindRelay.route(&wire).unwrap();
    assert_eq!(packet.destination_org_id, "org-b");
    assert_eq!(packet.wire, wire);
    assert!(!String::from_utf8_lossy(&packet.wire).contains("relay-cannot-read-this"));
}

#[tokio::test]
async fn p02_p03_outbound_outbox_reconnects_and_duplicate_returns_cached_receipt() {
    let signing_key = SigningKey::from_bytes(&[10; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-offline",
        "nonce-offline",
        "idem-offline",
        b"offline-secret-payload",
    );
    let wire = encode_envelope(&envelope).unwrap();
    let mut outbox = EncryptedOutbox::new();
    outbox.enqueue(&envelope).unwrap();
    let stored = serde_json::to_string(outbox.stored()).unwrap();
    assert!(!stored.contains("offline-secret-payload"));

    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let url = format!("ws://{address}");
    assert!(flush_outbox(&url, &mut outbox).await.is_err());
    assert!(!outbox.is_empty());

    let listener = TcpListener::bind(address).await.unwrap();
    let verifying_key = signing_key.verifying_key();
    let private_key = recipient.private_key.clone();
    let cache = Arc::new(Mutex::new(DeliveryCache::default()));
    let server_cache = Arc::clone(&cache);
    let server = tokio::spawn(async move {
        let mut receipts = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let incoming = match socket.next().await.unwrap().unwrap() {
                Message::Binary(bytes) => bytes.to_vec(),
                _ => panic!("expected binary envelope"),
            };
            let relayed = BlindRelay.route(&incoming).unwrap();
            assert_eq!(relayed.wire, incoming);
            let receipt = server_cache
                .lock()
                .unwrap()
                .deliver(
                    &relayed.wire,
                    &verifying_key,
                    &private_key,
                    NOW,
                    |plaintext| {
                        assert_eq!(plaintext, b"offline-secret-payload");
                        "receipt-original".into()
                    },
                )
                .unwrap();
            let response = serde_json::to_vec(&receipt).unwrap();
            receipts.push(receipt);
            socket.send(Message::Binary(response.into())).await.unwrap();
            socket.close(None).await.unwrap();
        }
        receipts
    });

    assert_eq!(flush_outbox(&url, &mut outbox).await.unwrap(), 1);
    assert!(outbox.is_empty());
    let response = send_envelope(&url, wire).await.unwrap();
    let duplicate: a2a_transport::DeliveryReceipt = serde_json::from_slice(&response).unwrap();
    assert!(duplicate.cached);
    assert_eq!(duplicate.result, "receipt-original");
    let receipts = server.await.unwrap();
    assert!(!receipts[0].cached);
    assert_eq!(receipts[0].result, receipts[1].result);
}
