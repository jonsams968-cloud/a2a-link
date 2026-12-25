use a2a_crypto::hpke_generate_keypair;
use a2a_protocol::{
    EncryptedPayload, EndpointRef, Envelope, ErrorCode, Hop, HpkeEncryption, IdentityChain,
    Signature, SPEC_VERSION,
};
use a2a_transport::{
    decode_envelope, encode_envelope, flush_outbox_with_config, open_envelope,
    seal_and_sign_envelope, send_envelope, send_envelope_with_config, BlindRelay, ClientConfig,
    DeliveryCache, EncryptedOutbox, MAX_ENVELOPE_BYTES,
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
    fixture_at(
        signing_key,
        recipient_public_key,
        message_id,
        nonce,
        idempotency_key,
        plaintext,
        "2026-12-11T09:59:00Z",
        "2026-12-11T10:05:00Z",
        "2026-12-11T10:04:00Z",
    )
}

#[allow(clippy::too_many_arguments)]
fn fixture_at(
    signing_key: &SigningKey,
    recipient_public_key: &[u8],
    message_id: &str,
    nonce: &str,
    idempotency_key: &str,
    plaintext: &[u8],
    issued_at: &str,
    expires_at: &str,
    deadline: &str,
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
        issued_at: issued_at.into(),
        expires_at: expires_at.into(),
        deadline: deadline.into(),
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

    let mut unsupported = envelope;
    unsupported.spec_version = "a2a-protocol/v9.9".into();
    let unsupported = seal_and_sign_envelope(
        unsupported,
        br#"{"operation":"read"}"#,
        &recipient.public_key,
        &signing_key,
        "sender-key",
    )
    .unwrap();
    assert_eq!(
        decode_envelope(
            &encode_envelope(&unsupported).unwrap(),
            &signing_key.verifying_key(),
            NOW,
        ),
        Err(ErrorCode::EnvUnsupportedVersion)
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
    let loopback = ClientConfig {
        allow_insecure_loopback: true,
    };
    assert!(flush_outbox_with_config(&url, &mut outbox, loopback)
        .await
        .is_err());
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

    assert_eq!(
        flush_outbox_with_config(&url, &mut outbox, loopback)
            .await
            .unwrap(),
        1
    );
    assert!(outbox.is_empty());
    let response = send_envelope_with_config(&url, wire, loopback)
        .await
        .unwrap();
    let duplicate: a2a_transport::DeliveryReceipt = serde_json::from_slice(&response).unwrap();
    assert!(duplicate.cached);
    assert_eq!(duplicate.result, "receipt-original");
    let receipts = server.await.unwrap();
    assert!(!receipts[0].cached);
    assert_eq!(receipts[0].result, receipts[1].result);
}

#[test]
fn delivery_cache_enforces_ttl_and_capacity_boundaries() {
    let signing_key = SigningKey::from_bytes(&[11; 32]);
    let recipient = hpke_generate_keypair();
    let first = fixture(
        &signing_key,
        &recipient.public_key,
        "message-ttl",
        "nonce-ttl",
        "idem-ttl",
        b"first",
    );
    let first_wire = encode_envelope(&first).unwrap();
    let mut cache = DeliveryCache::with_limits(2, 1);
    cache
        .deliver(
            &first_wire,
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| "first-receipt".into(),
        )
        .unwrap();
    let replacement = fixture(
        &signing_key,
        &recipient.public_key,
        "message-ttl-new",
        "nonce-ttl-new",
        "idem-ttl",
        b"replacement",
    );
    let receipt = cache
        .deliver(
            &encode_envelope(&replacement).unwrap(),
            &signing_key.verifying_key(),
            &recipient.private_key,
            "2026-12-11T10:00:02Z",
            |_| "after-ttl".into(),
        )
        .unwrap();
    assert_eq!(receipt.result, "after-ttl");

    let mut cache = DeliveryCache::with_limits(2, 3600);
    for index in 0..3 {
        let envelope = fixture(
            &signing_key,
            &recipient.public_key,
            &format!("message-{index}"),
            &format!("nonce-{index}"),
            &format!("idem-{index}"),
            b"capacity",
        );
        cache
            .deliver(
                &encode_envelope(&envelope).unwrap(),
                &signing_key.verifying_key(),
                &recipient.private_key,
                &format!("2026-12-11T10:00:0{index}Z"),
                |_| "capacity-receipt".into(),
            )
            .unwrap();
    }
    assert_eq!(cache.len(), 2);
}

#[tokio::test]
async fn client_rejects_plaintext_ws_by_default() {
    let error = send_envelope("ws://127.0.0.1:9000", vec![])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let error = send_envelope_with_config(
        "ws://example.com:9000",
        vec![],
        ClientConfig {
            allow_insecure_loopback: true,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn outbox_does_not_acknowledge_an_unrelated_message() {
    let signing_key = SigningKey::from_bytes(&[12; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-expected",
        "nonce-expected",
        "idem-expected",
        b"payload",
    );
    let mut outbox = EncryptedOutbox::new();
    outbox.enqueue(&envelope).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let _ = socket.next().await;
        socket
            .send(Message::Text(
                r#"{"message_id":"message-attacker","result":"forged","cached":false}"#.into(),
            ))
            .await
            .unwrap();
        socket.close(None).await.unwrap();
    });
    let error = flush_outbox_with_config(
        &format!("ws://{address}"),
        &mut outbox,
        ClientConfig {
            allow_insecure_loopback: true,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(!outbox.is_empty());
    server.await.unwrap();
}

#[test]
fn loopback_allowance_requires_ip_literal_not_localhost_dns() {
    let config = ClientConfig {
        allow_insecure_loopback: true,
    };
    assert!(a2a_transport::validate_gateway_url("ws://127.0.0.1:9000", config).is_ok());
    assert!(a2a_transport::validate_gateway_url("ws://[::1]:9000", config).is_ok());
    assert!(a2a_transport::validate_gateway_url("ws://localhost:9000", config).is_err());
    assert!(a2a_transport::validate_gateway_url("ws://127.0.0.1.evil.test:9000", config).is_err());

    // Control characters, whitespace, userinfo, fragments, and link-local / unspecified IPs must be rejected.
    for bad in [
        "wss://relay.example\r\n/foo",
        "wss://relay.example\t/foo",
        "wss://user:pass@relay.example/ws",
        "wss://relay.example/ws#frag",
        "wss:///no-host",
        "wss://0.0.0.0:9000",
        "wss://[::]:9000",
        "wss://169.254.169.254/latest",
        "wss://[fe80::1]:9000",
        "wss://[::ffff:169.254.169.254]:9000",
    ] {
        assert!(
            a2a_transport::validate_gateway_url(bad, config).is_err(),
            "expected validate_gateway_url to reject `{bad:?}`"
        );
    }
}

#[tokio::test]
async fn relay_rejects_second_live_provider_for_same_org() {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let bound = a2a_transport::bind_blind_relay("127.0.0.1:0")
        .await
        .unwrap();
    let address = bound.local_addr();
    let server = tokio::spawn(async move {
        let _ = bound.run().await;
    });
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let public_hex: String = signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let (mut first, _) = tokio_tungstenite::connect_async(format!("ws://{address}"))
        .await
        .unwrap();
    first
        .send(Message::Text(
            r#"{"type":"register","org_id":"org-b"}"#.into(),
        ))
        .await
        .unwrap();
    let challenge: serde_json::Value =
        serde_json::from_str(first.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(challenge["type"], "challenge");
    let nonce = challenge["nonce"].as_str().unwrap().to_string();
    let message = a2a_transport::relay_register_message("org-b", &nonce);
    let proof = serde_json::json!({
        "type": "register-proof",
        "org_id": "org-b",
        "nonce": nonce,
        "key_id": "org-b-root",
        "org_public_key": public_hex,
        "signature": base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(message.as_bytes()).to_bytes()),
    });
    first
        .send(Message::Text(proof.to_string().into()))
        .await
        .unwrap();
    let ack = first.next().await.unwrap().unwrap();
    assert!(ack.to_text().unwrap().contains("registered"));

    let (mut second, _) = tokio_tungstenite::connect_async(format!("ws://{address}"))
        .await
        .unwrap();
    second
        .send(Message::Text(
            r#"{"type":"register","org_id":"org-b"}"#.into(),
        ))
        .await
        .unwrap();
    let challenge: serde_json::Value =
        serde_json::from_str(second.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    let nonce = challenge["nonce"].as_str().unwrap().to_string();
    let message = a2a_transport::relay_register_message("org-b", &nonce);
    let proof = serde_json::json!({
        "type": "register-proof",
        "org_id": "org-b",
        "nonce": nonce,
        "key_id": "org-b-root",
        "org_public_key": public_hex,
        "signature": base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(message.as_bytes()).to_bytes()),
    });
    second
        .send(Message::Text(proof.to_string().into()))
        .await
        .unwrap();
    let rejected = second.next().await.unwrap().unwrap();
    assert!(rejected
        .to_text()
        .unwrap()
        .contains("ORG_ALREADY_REGISTERED"));
    server.abort();
}

#[test]
fn delivery_cache_wal_append_is_o1_and_compaction_trims() {
    use std::fs;
    use std::time::{Duration as StdDuration, Instant};

    let dir = std::env::temp_dir().join(format!("a2a-delivery-wal-o1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("delivery-cache.wal");
    let signing_key = SigningKey::from_bytes(&[15; 32]);
    let recipient = hpke_generate_keypair();
    let mut cache = DeliveryCache::load_from(&wal_path, 10_000, 3600).unwrap();
    let fixed_result = "r".repeat(64);
    let mut wal_sizes = Vec::new();
    let mut blob_sizes = Vec::new();
    let mut durations = Vec::new();
    let mut last_wire = Vec::new();

    for index in 0..1000u32 {
        let envelope = fixture(
            &signing_key,
            &recipient.public_key,
            &format!("message-{index:04}"),
            &format!("nonce-{index:04}"),
            &format!("idem-{index:04}"),
            b"constant-payload",
        );
        let wire = encode_envelope(&envelope).unwrap();
        let before = fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        let started = Instant::now();
        let receipt = cache
            .deliver(
                &wire,
                &signing_key.verifying_key(),
                &recipient.private_key,
                NOW,
                |_| fixed_result.clone(),
            )
            .unwrap();
        durations.push(started.elapsed());
        assert_eq!(receipt.result, fixed_result);
        let after = fs::metadata(&wal_path).unwrap().len();
        let (last_wal, last_blob) = cache.last_persist_bytes();
        assert_eq!(after - before, last_wal as u64);
        assert!(last_wal <= 1024, "WAL record grew to {last_wal} bytes");
        wal_sizes.push(last_wal);
        blob_sizes.push(last_blob);
        if index == 999 {
            last_wire = wire;
        }
    }
    assert_eq!(cache.len(), 1000);
    assert!(wal_sizes.iter().all(|size| *size == wal_sizes[0]));
    assert!(blob_sizes.iter().all(|size| *size == blob_sizes[0]));
    assert!(fs::metadata(&wal_path).unwrap().len() < 1_100_000);
    let early_avg: StdDuration = durations[100..200].iter().sum::<StdDuration>() / 100;
    let late_avg: StdDuration = durations[900..1000].iter().sum::<StdDuration>() / 100;
    assert!(
        late_avg <= early_avg * 10 + StdDuration::from_millis(5),
        "late append not O(1): early={early_avg:?} late={late_avg:?}"
    );

    let duplicate = cache
        .deliver(
            &last_wire,
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| panic!("duplicate must not execute"),
        )
        .unwrap();
    assert!(duplicate.cached);
    assert_eq!(duplicate.result, fixed_result);
    drop(cache);

    let mut reloaded = DeliveryCache::load_from(&wal_path, 10_000, 3600).unwrap();
    assert_eq!(reloaded.len(), 1000);
    let duplicate = reloaded
        .deliver(
            &last_wire,
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| panic!("restart duplicate must not execute"),
        )
        .unwrap();
    assert!(duplicate.cached);
    assert_eq!(duplicate.result, fixed_result);

    let compact_wal = dir.join("compact.wal");
    let mut compact_cache = DeliveryCache::load_from(&compact_wal, 5, 3600).unwrap();
    for index in 0..12u32 {
        let envelope = fixture(
            &signing_key,
            &recipient.public_key,
            &format!("compact-message-{index:04}"),
            &format!("compact-nonce-{index:04}"),
            &format!("compact-idem-{index:04}"),
            b"compact",
        );
        compact_cache
            .deliver(
                &encode_envelope(&envelope).unwrap(),
                &signing_key.verifying_key(),
                &recipient.private_key,
                NOW,
                |_| fixed_result.clone(),
            )
            .unwrap();
    }
    assert_eq!(compact_cache.len(), 5);
    assert_eq!(
        fs::read_to_string(&compact_wal).unwrap().lines().count(),
        12
    );
    compact_cache.compact().unwrap();
    assert_eq!(fs::read_to_string(&compact_wal).unwrap().lines().count(), 5);
    let reloaded_compact = DeliveryCache::load_from(&compact_wal, 5, 3600).unwrap();
    assert_eq!(reloaded_compact.len(), 5);
    let compact_len_before_torn = fs::read_to_string(&compact_wal).unwrap().lines().count();

    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&compact_wal)
            .unwrap();
        file.write_all(b"{\"v\":1,\"torn\":").unwrap();
    }
    let _repaired = DeliveryCache::load_from(&compact_wal, 5, 3600).unwrap();
    let repaired_text = fs::read_to_string(&compact_wal).unwrap();
    assert_eq!(repaired_text.lines().count(), compact_len_before_torn);
    assert!(!repaired_text.contains("torn"));
    assert!(repaired_text.ends_with('\n'));

    eprintln!(
        "delivery_wal_1000 wal_bytes_per_append={} blob_bytes_per_append={} early_avg={early_avg:?} late_avg={late_avg:?}",
        wal_sizes[0], blob_sizes[0]
    );
    let _ = fs::remove_dir_all(&dir);
}

async fn relay_register(
    address: std::net::SocketAddr,
    org_id: &str,
    signing: &SigningKey,
) -> serde_json::Value {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{address}"))
        .await
        .unwrap();
    socket
        .send(Message::Text(
            serde_json::json!({"type": "register", "org_id": org_id})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let challenge: serde_json::Value =
        serde_json::from_str(socket.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    let nonce = challenge["nonce"].as_str().unwrap().to_string();
    let message = a2a_transport::relay_register_message(org_id, &nonce);
    let public_hex: String = signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let proof = serde_json::json!({
        "type": "register-proof",
        "org_id": org_id,
        "nonce": nonce,
        "key_id": format!("{org_id}-root"),
        "org_public_key": public_hex,
        "signature": base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(message.as_bytes()).to_bytes()),
    });
    socket
        .send(Message::Text(proof.to_string().into()))
        .await
        .unwrap();
    let text = socket
        .next()
        .await
        .unwrap()
        .unwrap()
        .to_text()
        .unwrap()
        .to_string();
    serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({"raw": text}))
}

#[tokio::test]
async fn relay_persists_tofu_pins_across_restart_and_rejects_key_swap() {
    use std::collections::HashMap;
    use std::fs;

    let dir = std::env::temp_dir().join(format!("a2a-relay-pins-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pin_path = dir.join("relay-pins.json");
    let first_key = SigningKey::from_bytes(&[21; 32]);
    let attacker_key = SigningKey::from_bytes(&[22; 32]);

    let bound = a2a_transport::bind_blind_relay_with_pins(
        "127.0.0.1:0",
        HashMap::new(),
        Some(pin_path.clone()),
    )
    .await
    .unwrap();
    let first_addr = bound.local_addr();
    let server = tokio::spawn(async move {
        let _ = bound.run().await;
    });
    let ack = relay_register(first_addr, "org-a", &first_key).await;
    assert_eq!(ack["type"], "registered");
    assert!(pin_path.exists(), "TOFU pin must be persisted before ack");
    server.abort();

    let persisted = fs::read_to_string(&pin_path).unwrap();
    assert!(persisted.contains("version"));
    assert!(persisted.contains("pins"));

    let bound = a2a_transport::bind_blind_relay_with_pins(
        "127.0.0.1:0",
        HashMap::new(),
        Some(pin_path.clone()),
    )
    .await
    .unwrap();
    let second_addr = bound.local_addr();
    let server = tokio::spawn(async move {
        let _ = bound.run().await;
    });
    let rejected = relay_register(second_addr, "org-a", &attacker_key).await;
    assert_eq!(rejected["error"], "UNTRUSTED_ORG_KEY");
    let accepted = relay_register(second_addr, "org-a", &first_key).await;
    assert_eq!(accepted["type"], "registered");
    server.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delivery_cache_expiry_survives_restart_and_compact_reclaims_blobs() {
    use std::fs;

    let dir = std::env::temp_dir().join(format!("a2a-delivery-ttl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("delivery-cache.wal");
    let blob_dir = wal_path.with_extension("blobs");
    let signing_key = SigningKey::from_bytes(&[31; 32]);
    let recipient = hpke_generate_keypair();
    let t0 = "2026-12-11T10:00:00Z";
    let t90 = "2026-12-11T11:30:00Z";
    let m1 = fixture_at(
        &signing_key,
        &recipient.public_key,
        "ttl-message-1",
        "ttl-nonce-1",
        "ttl-idem-1",
        b"payload-m1",
        "2026-12-11T09:59:00Z",
        "2026-12-11T12:00:00Z",
        "2026-12-11T11:59:00Z",
    );
    let m2 = fixture_at(
        &signing_key,
        &recipient.public_key,
        "ttl-message-2",
        "ttl-nonce-2",
        "ttl-idem-2",
        b"payload-m2",
        "2026-12-11T11:29:00Z",
        "2026-12-11T12:30:00Z",
        "2026-12-11T12:29:00Z",
    );
    let wire_m1 = encode_envelope(&m1).unwrap();
    let wire_m2 = encode_envelope(&m2).unwrap();

    let mut cache = DeliveryCache::load_from(&wal_path, 100, 3600).unwrap();
    let first = cache
        .deliver(
            &wire_m1,
            &signing_key.verifying_key(),
            &recipient.private_key,
            t0,
            |_| "receipt-m1".into(),
        )
        .unwrap();
    assert!(!first.cached);
    let m1_blob = fs::read_dir(&blob_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .next()
        .expect("m1 blob");
    assert!(m1_blob.exists());

    let second = cache
        .deliver(
            &wire_m2,
            &signing_key.verifying_key(),
            &recipient.private_key,
            t90,
            |_| "receipt-m2".into(),
        )
        .unwrap();
    assert!(!second.cached);
    assert_eq!(cache.len(), 1, "expired m1 must be evicted from memory");
    assert!(
        m1_blob.exists(),
        "runtime TTL eviction must leave blob reclamation to compact"
    );
    assert_eq!(fs::read_dir(&blob_dir).unwrap().count(), 2);
    drop(cache);

    let mut reloaded = DeliveryCache::load_from(&wal_path, 100, 3600)
        .expect("reload must tolerate WAL entries that expired at runtime");
    let duplicate_m2 = reloaded
        .deliver(
            &wire_m2,
            &signing_key.verifying_key(),
            &recipient.private_key,
            t90,
            |_| panic!("m2 must replay from cache after restart"),
        )
        .unwrap();
    assert!(duplicate_m2.cached);
    assert_eq!(duplicate_m2.result, "receipt-m2");
    assert_eq!(
        reloaded.len(),
        1,
        "expired m1 must be evicted on replay read"
    );
    assert!(m1_blob.exists());

    reloaded.compact().unwrap();
    assert!(
        !m1_blob.exists(),
        "compact must reclaim unreferenced m1 blob"
    );
    assert_eq!(fs::read_dir(&blob_dir).unwrap().count(), 1);

    let redelivered_m1 = reloaded
        .deliver(
            &wire_m1,
            &signing_key.verifying_key(),
            &recipient.private_key,
            t90,
            |_| "receipt-m1-new".into(),
        )
        .unwrap();
    assert!(
        !redelivered_m1.cached,
        "expired m1 must no longer hit cache"
    );
    assert_eq!(redelivered_m1.result, "receipt-m1-new");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delivery_cache_reload_after_max_entries_shrink_succeeds() {
    use std::fs;

    let dir = std::env::temp_dir().join(format!(
        "a2a-delivery-capacity-shrink-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("delivery-cache.wal");
    let blob_dir = wal_path.with_extension("blobs");
    let signing_key = SigningKey::from_bytes(&[32; 32]);
    let recipient = hpke_generate_keypair();
    let now = "2026-12-11T10:00:00Z";
    let mut cache = DeliveryCache::load_from(&wal_path, 10, 3600).unwrap();
    for index in 0..6u32 {
        let envelope = fixture_at(
            &signing_key,
            &recipient.public_key,
            &format!("capacity-message-{index:04}"),
            &format!("capacity-nonce-{index:04}"),
            &format!("capacity-idem-{index:04}"),
            b"capacity",
            "2026-12-11T09:59:00Z",
            "2026-12-11T10:05:00Z",
            "2026-12-11T10:04:00Z",
        );
        cache
            .deliver(
                &encode_envelope(&envelope).unwrap(),
                &signing_key.verifying_key(),
                &recipient.private_key,
                now,
                |_| "receipt-capacity".into(),
            )
            .unwrap();
    }
    assert_eq!(cache.len(), 6);
    drop(cache);
    assert_eq!(fs::read_dir(&blob_dir).unwrap().count(), 6);

    let shrunk = DeliveryCache::load_from(&wal_path, 3, 3600)
        .expect("reload with smaller max_entries must not delete WAL blobs");
    assert_eq!(shrunk.len(), 3);
    assert_eq!(
        fs::read_dir(&blob_dir).unwrap().count(),
        6,
        "capacity eviction during load must not delete blobs"
    );
    drop(shrunk);

    let expanded = DeliveryCache::load_from(&wal_path, 10, 3600)
        .expect("reload with restored max_entries must still find all blobs");
    assert_eq!(expanded.len(), 6);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delivery_cache_rejects_malformed_blob_file_paths_in_wal() {
    use std::fs;

    let dir = std::env::temp_dir().join(format!("a2a-delivery-bad-blob-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("delivery-cache.wal");
    let signing_key = SigningKey::from_bytes(&[33; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "bad-blob-message",
        "bad-blob-nonce",
        "bad-blob-idem",
        b"payload",
    );
    let mut cache = DeliveryCache::load_from(&wal_path, 10, 3600).unwrap();
    cache
        .deliver(
            &encode_envelope(&envelope).unwrap(),
            &signing_key.verifying_key(),
            &recipient.private_key,
            NOW,
            |_| "receipt".into(),
        )
        .unwrap();
    drop(cache);
    let raw = fs::read_to_string(&wal_path).unwrap();
    let mut record: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
    record["blob_file"] = serde_json::json!("../../outside.blob");
    fs::write(&wal_path, format!("{record}\n")).unwrap();
    let error = DeliveryCache::load_from(&wal_path, 10, 3600).unwrap_err();
    assert!(
        error.contains("invalid delivery WAL record fields"),
        "{error}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn blind_relay_routes_light_header_without_parsing_envelope_body() {
    let relay = BlindRelay;
    let not_an_envelope = b"this-is-not-a-valid-envelope-body";
    let frame = a2a_transport::encode_routed_frame("org-b", not_an_envelope).unwrap();
    let packet = relay.route_frame(&frame).unwrap();
    assert_eq!(packet.destination_org_id, "org-b");
    assert_eq!(packet.wire, not_an_envelope);

    let malformed_header = b"A2RH\x00\x00".to_vec();
    assert_eq!(
        relay.route_frame(&malformed_header).unwrap_err(),
        ErrorCode::EnvPayloadInvalid
    );
    assert!(a2a_transport::encode_routed_frame("org-b", &[]).is_err());
    let empty_wire_header = b"A2RH\x00\x05org-b".to_vec();
    assert_eq!(
        relay.route_frame(&empty_wire_header).unwrap_err(),
        ErrorCode::EnvPayloadInvalid
    );
    assert_eq!(
        a2a_transport::decode_routed_frame(&empty_wire_header).unwrap_err(),
        ErrorCode::EnvPayloadInvalid
    );

    let signing_key = SigningKey::from_bytes(&[11; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-header-fallback",
        "nonce-header-fallback",
        "idem-header-fallback",
        b"fallback",
    );
    let wire = encode_envelope(&envelope).unwrap();
    let packet = relay.route_frame(&wire).unwrap();
    assert_eq!(packet.destination_org_id, "org-b");
    assert_eq!(packet.wire, wire);
}

#[test]
fn delivery_cache_two_phase_admission_blocks_concurrent_duplicates() {
    let signing_key = SigningKey::from_bytes(&[11; 32]);
    let recipient = hpke_generate_keypair();
    let envelope = fixture(
        &signing_key,
        &recipient.public_key,
        "message-ticket",
        "nonce-ticket",
        "idem-ticket",
        b"ticket",
    );
    let wire = encode_envelope(&envelope).unwrap();
    let verified = decode_envelope(&wire, &signing_key.verifying_key(), NOW).unwrap();
    let mut cache = DeliveryCache::with_limits(16, 3600);
    let ticket = match cache
        .begin_preverified(&wire, &verified, b"ticket", NOW)
        .unwrap()
    {
        a2a_transport::DeliveryLookup::Fresh(ticket) => ticket,
        a2a_transport::DeliveryLookup::Cached(_) => panic!("first admission must be fresh"),
    };
    assert_eq!(
        cache
            .begin_preverified(&wire, &verified, b"ticket", NOW)
            .unwrap_err(),
        ErrorCode::EnvReplayDetected
    );
    cache.abort_preverified(ticket);
    let ticket = match cache
        .begin_preverified(&wire, &verified, b"ticket", NOW)
        .unwrap()
    {
        a2a_transport::DeliveryLookup::Fresh(ticket) => ticket,
        a2a_transport::DeliveryLookup::Cached(_) => panic!("abort should release admission"),
    };
    cache
        .finish_preverified(ticket, "persisted-result")
        .unwrap();
    let replay = cache
        .begin_preverified(&wire, &verified, b"ticket", NOW)
        .unwrap();
    match replay {
        a2a_transport::DeliveryLookup::Cached(receipt) => {
            assert_eq!(receipt.result, "persisted-result");
            assert!(receipt.cached);
        }
        a2a_transport::DeliveryLookup::Fresh(_) => panic!("persisted delivery must be cached"),
    }

    // RAII guard: dropping without finish/abort releases the in-flight slot.
    let guarded = std::sync::Mutex::new(DeliveryCache::with_limits(16, 3600));
    let (guard_wire, guard_verified, guard_ticket) = {
        let envelope = fixture(
            &signing_key,
            &recipient.public_key,
            "message-guard",
            "nonce-guard",
            "idem-guard",
            b"guard",
        );
        let wire = encode_envelope(&envelope).unwrap();
        let verified = decode_envelope(&wire, &signing_key.verifying_key(), NOW).unwrap();
        let ticket = match guarded
            .lock()
            .unwrap()
            .begin_preverified(&wire, &verified, b"guard", NOW)
            .unwrap()
        {
            a2a_transport::DeliveryLookup::Fresh(ticket) => ticket,
            a2a_transport::DeliveryLookup::Cached(_) => panic!("first admission must be fresh"),
        };
        (wire, verified, ticket)
    };
    {
        let guard = a2a_transport::DeliveryInflightGuard::new(&guarded, &guard_ticket);
        drop(guard);
    }
    let retried = guarded
        .lock()
        .unwrap()
        .begin_preverified(&guard_wire, &guard_verified, b"guard", NOW)
        .unwrap();
    match retried {
        a2a_transport::DeliveryLookup::Fresh(ticket) => {
            guarded.lock().unwrap().abort_preverified(ticket);
        }
        a2a_transport::DeliveryLookup::Cached(_) => {
            panic!("dropped guard must release the in-flight admission")
        }
    }
}

#[tokio::test]
async fn connection_pool_reuses_connection_and_reconnects_after_peer_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepts_server = Arc::clone(&accepts);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let index = accepts_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut served = 0usize;
                while let Some(Ok(message)) = socket.next().await {
                    let Message::Binary(bytes) = message else {
                        continue;
                    };
                    let mut reply = b"ok:".to_vec();
                    reply.extend_from_slice(&bytes);
                    if socket.send(Message::Binary(reply.into())).await.is_err() {
                        break;
                    }
                    served += 1;
                    if index == 0 && served >= 1 {
                        let _ = socket.close(None).await;
                        break;
                    }
                }
            });
        }
    });

    let url = format!("ws://{addr}");
    let pool = a2a_transport::ConnectionPool::new(
        &url,
        ClientConfig {
            allow_insecure_loopback: true,
        },
        4,
    )
    .unwrap();
    assert_eq!(pool.send(b"a".to_vec()).await.unwrap(), b"ok:a");
    assert_eq!(pool.send(b"b".to_vec()).await.unwrap(), b"ok:b");
    assert_eq!(pool.send(b"c".to_vec()).await.unwrap(), b"ok:c");
    assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(pool.idle_count(), 1);
    server.abort();
}
