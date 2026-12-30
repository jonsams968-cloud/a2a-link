#![forbid(unsafe_code)]

use a2a_protocol::{
    ErrorCode, Signature, StandardSurfaceKind, SurfaceDescriptorV2, SURFACE_SPEC_VERSION_V2,
};
use a2a_runtime::{
    authorize_and_consume_peer_acl, create_scoped_pairing_offer, create_signed_knock, decide_knock,
    decrypt_sealed_bytes, encode_knock_wire, encrypt_sealed_bytes, export_peer,
    export_public_agent_card, finalize_peer_acl_usage, import_peer, init, list_blocked_peers,
    list_pending_knocks, load_peer_metadata, peer_can_discover_surface, purge_expired_guests,
    receive_knock, redact_json_value, redact_sensitive_output, save_doorbell_config, unblock_peer,
    update_peer_policy, validate_and_resolve_egress, validate_isolated_profile_dir,
    verify_public_agent_card, AsyncJobKind, AsyncJobManager, AsyncJobState, DnsResolver,
    DoorbellConfig, DropSlotStatus, DropStorageBackend, EgressAuditSink, EgressBlockedEvent,
    EgressPolicy, KnockDecision, KnockReceiveOutcome, LocalDropStorage, LocalEgressProxy,
    PairingEndpoints, PeerApprovalMode, PeerPolicy, PublicSurfaceEntry, TrustCircle,
    MAX_ACTIVE_ASYNC_JOBS,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TEST_PASSPHRASE: &str = "v070-security-redteam-passphrase";
static ENV_INIT: Once = Once::new();
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn ensure_env() {
    ENV_INIT.call_once(|| std::env::set_var("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE));
}

fn fresh_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "a2a-v070-sec-{label}-{}-{nanos}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_node(label: &str, org: &str, principal: &str) -> PathBuf {
    ensure_env();
    let dir = fresh_dir(label);
    init(&dir, org, principal, "a2a-node", "2026-12-20T00:00:00Z").unwrap();
    dir
}

// ---------------------------------------------------------------------------
// 1. JSON Schema & SurfaceDescriptor v0.2 Contract Verification
// ---------------------------------------------------------------------------

#[test]
fn v070_json_schemas_parse_and_surface_descriptor_v2_validates() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    for rel in [
        "spec/surface/trust-circle-v0.1.json",
        "spec/surface/surface-descriptor-v0.2.json",
        "spec/surface/sealed-drop-v0.1.json",
    ] {
        let full = repo_root.join(rel);
        let raw = std::fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("failed reading schema {}: {e}", full.display()));
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", full.display()));
        assert!(parsed.get("$schema").is_some(), "missing $schema in {rel}");
        assert!(parsed.get("title").is_some(), "missing title in {rel}");
    }

    let valid = SurfaceDescriptorV2 {
        spec_version: SURFACE_SPEC_VERSION_V2.into(),
        record_type: "SurfaceDescriptor".into(),
        descriptor_id: "sd-v2-demo".into(),
        network_id: "a2a-default".into(),
        org_id: "org-node-a".into(),
        resource: "a2a://org-node-a.local".into(),
        surface_kind: StandardSurfaceKind::ControlledAgent,
        surface_id: "web-reader".into(),
        public_discoverable: false,
        async_supported: true,
        max_bytes: 65_536,
        timeout_ms: 30_000,
        max_concurrent: 2,
        summary: Some("Isolated browser agent".into()),
        issued_at: "2026-12-20T00:00:00Z".into(),
        expires_at: "2026-12-21T00:00:00Z".into(),
        signature: Signature {
            algorithm: "Ed25519".into(),
            key_id: "key-1".into(),
            value: "00".into(),
        },
    };
    assert!(valid.validate().is_ok());

    let mut invalid = valid.clone();
    invalid.spec_version = "wrong-version".into();
    assert!(invalid.validate().is_err());

    let mut zero_bytes = valid;
    zero_bytes.max_bytes = 0;
    assert!(zero_bytes.validate().is_err());
}

// ---------------------------------------------------------------------------
// 2. Three-Circle Trust, Fail-Closed Per-Peer ACL, Scoped Invites & Guest Auto-Reclaim
// ---------------------------------------------------------------------------

#[test]
fn three_circle_acl_enforces_fail_closed_boundaries_and_guest_auto_reclaim() {
    let now = "2026-12-20T01:00:00Z";
    let dir_owner = init_node("owner", "org-owner", "owner");
    let dir_self = init_node("self", "org-self-mac", "owner-mac");
    let dir_friend = init_node("friend", "org-friend-bob", "bob");
    let dir_guest = init_node("guest", "org-guest-once", "guest");

    // Import self device WITHOUT circle metadata -> legacy compat defaults to SelfDevice
    let bundle_self = export_peer(&dir_self, now).unwrap();
    import_peer(&dir_owner, &bundle_self).unwrap();
    let self_meta = load_peer_metadata(&dir_owner, "org-self-mac");
    assert_eq!(self_meta.circle, TrustCircle::SelfDevice);
    assert!(peer_can_discover_surface(
        &dir_owner,
        "org-self-mac",
        StandardSurfaceKind::Data,
        "docs",
        now
    ));

    // Import friend with explicit fail-closed ACL: ONLY Data("docs") allowed
    let bundle_friend = export_peer(&dir_friend, now).unwrap();
    import_peer(&dir_owner, &bundle_friend).unwrap();
    let friend_policy = PeerPolicy {
        allowed_surface_kinds: vec![StandardSurfaceKind::Data],
        allowed_surface_ids: vec!["docs".into()],
        approval_mode: PeerApprovalMode::AutoReadOnly,
        max_calls: Some(2),
        used_calls: 0,
        max_bytes: Some(1024),
        used_bytes: 0,
        expires_at: Some("2026-12-20T05:00:00Z".into()),
        label: Some("Bob (Docs Reader)".into()),
    };
    update_peer_policy(
        &dir_owner,
        "org-friend-bob",
        TrustCircle::Friend,
        Some("Bob".into()),
        Some(friend_policy),
        now,
    )
    .unwrap();

    // Surface discovery projection only exposes authorized Data("docs")
    assert!(peer_can_discover_surface(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Data,
        "docs",
        now
    ));
    assert!(!peer_can_discover_surface(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Data,
        "private-secrets",
        now
    ));
    assert!(!peer_can_discover_surface(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::ControlledAgent,
        "web-reader",
        now
    ));

    // Unauthorized surface kind or ID -> PolicyDenied (fail closed!)
    let err_kind = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Transfer,
        "transfer",
        0,
        now,
    )
    .unwrap_err();
    assert_eq!(err_kind, ErrorCode::PolicyDenied);

    let err_id = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Data,
        "private-secrets",
        0,
        now,
    )
    .unwrap_err();
    assert_eq!(err_id, ErrorCode::PolicyDenied);

    // Authorized call #1 and #2 succeed; #3 hits max_calls budget -> PolicyDenied
    let d1 = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Data,
        "docs",
        0,
        now,
    )
    .unwrap();
    assert!(!d1.guest_reclaim_after_call);
    finalize_peer_acl_usage(&dir_owner, "org-friend-bob", 256, false);

    let _d2 = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Data,
        "docs",
        0,
        now,
    )
    .unwrap();
    finalize_peer_acl_usage(&dir_owner, "org-friend-bob", 256, false);

    let err_budget = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-friend-bob",
        StandardSurfaceKind::Data,
        "docs",
        0,
        now,
    )
    .unwrap_err();
    assert_eq!(err_budget, ErrorCode::PolicyDenied);

    // Guest ticket: single call succeeds and auto-reclaims peer immediately after call!
    let bundle_guest = export_peer(&dir_guest, now).unwrap();
    import_peer(&dir_owner, &bundle_guest).unwrap();
    let guest_policy = PeerPolicy {
        allowed_surface_kinds: vec![StandardSurfaceKind::Data],
        allowed_surface_ids: vec!["public-brief".into()],
        approval_mode: PeerApprovalMode::AlwaysAsk,
        max_calls: Some(1),
        used_calls: 0,
        max_bytes: None,
        used_bytes: 0,
        expires_at: Some("2026-12-20T01:15:00Z".into()),
        label: Some("One-shot guest".into()),
    };
    update_peer_policy(
        &dir_owner,
        "org-guest-once",
        TrustCircle::Guest,
        None,
        Some(guest_policy),
        now,
    )
    .unwrap();

    let dg = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-guest-once",
        StandardSurfaceKind::Data,
        "public-brief",
        0,
        now,
    )
    .unwrap();
    assert!(dg.guest_reclaim_after_call);
    finalize_peer_acl_usage(&dir_owner, "org-guest-once", 64, true);

    // 2nd call MUST fail because guest peer has been auto-reclaimed!
    let err_second = authorize_and_consume_peer_acl(
        &dir_owner,
        "org-guest-once",
        StandardSurfaceKind::Data,
        "public-brief",
        0,
        now,
    )
    .unwrap_err();
    assert_eq!(err_second, ErrorCode::PolicyDenied);

    // Expired guest cleanup check
    let dir_guest2 = init_node("guest2", "org-guest-expired", "guest2");
    import_peer(&dir_owner, &export_peer(&dir_guest2, now).unwrap()).unwrap();
    update_peer_policy(
        &dir_owner,
        "org-guest-expired",
        TrustCircle::Guest,
        None,
        Some(PeerPolicy {
            allowed_surface_kinds: vec![StandardSurfaceKind::Data],
            allowed_surface_ids: vec!["public-brief".into()],
            approval_mode: PeerApprovalMode::AlwaysAsk,
            max_calls: Some(1),
            used_calls: 0,
            max_bytes: None,
            used_bytes: 0,
            expires_at: Some("2026-12-20T01:10:00Z".into()),
            label: None,
        }),
        now,
    )
    .unwrap();
    let purged = purge_expired_guests(&dir_owner, "2026-12-20T02:00:00Z").unwrap();
    assert_eq!(purged, vec!["org-guest-expired".to_string()]);

    // Scoped pairing offer embeds signed circle & policy preview
    let scoped_policy = PeerPolicy {
        allowed_surface_kinds: vec![StandardSurfaceKind::Data],
        allowed_surface_ids: vec!["shared-brief".into()],
        approval_mode: PeerApprovalMode::AlwaysAsk,
        max_calls: Some(10),
        used_calls: 0,
        max_bytes: None,
        used_bytes: 0,
        expires_at: Some("2026-12-21T00:00:00Z".into()),
        label: Some("Design Partner".into()),
    };
    let offer = create_scoped_pairing_offer(
        &dir_owner,
        600,
        PairingEndpoints {
            relay_url: Some("wss://relay.example.com".into()),
            oracle_url: None,
        },
        false,
        TrustCircle::Friend,
        Some("Design Partner".into()),
        Some(scoped_policy),
        now,
    )
    .unwrap();
    assert!(offer.code.starts_with("a2a-pair-v1."));
}

// ---------------------------------------------------------------------------
// 3. Doorbell (`Knock`), Public Agent Card Zero-Leak & Anti-Abuse Guardrails
// ---------------------------------------------------------------------------

#[test]
fn doorbell_enforces_fail_closed_public_card_blocklist_cooldown_and_4way_disposition() {
    let now = "2026-12-20T01:00:00Z";
    let dir_host = init_node("db-host", "org-host", "host");
    let dir_stranger = init_node("db-stranger", "org-stranger", "stranger");
    let dir_spammer = init_node("db-spammer", "org-spammer", "spammer");

    // 1. Default doorbell_enabled == false -> PublicAgentCard export fails closed & knocks rejected
    assert!(export_public_agent_card(&dir_host, now).is_err());
    let knock_disabled = create_signed_knock(
        &dir_stranger,
        "Stranger Alice",
        "Hello!",
        StandardSurfaceKind::Data,
        "public-catalog",
        "read catalog",
        true,
        now,
    )
    .unwrap();
    assert_eq!(
        receive_knock(&dir_host, knock_disabled.clone(), now).unwrap(),
        KnockReceiveOutcome::RejectedDisabled
    );

    // 2. Enable doorbell with ONE public_discoverable surface and ONE non-public surface
    save_doorbell_config(
        &dir_host,
        DoorbellConfig {
            version: 1,
            enabled: true,
            public_relay_hint: Some("wss://relay.public.example".into()),
            cooldown_secs: 60,
            max_pending: 64,
            public_surfaces: vec![
                PublicSurfaceEntry {
                    surface_kind: StandardSurfaceKind::Data,
                    surface_id: "public-catalog".into(),
                    title: "Public Catalog".into(),
                    summary: "Read-only catalog".into(),
                    public_discoverable: true,
                },
                PublicSurfaceEntry {
                    surface_kind: StandardSurfaceKind::ControlledAgent,
                    surface_id: "private-browser".into(),
                    title: "Private Browser".into(),
                    summary: "Must never leak".into(),
                    public_discoverable: false,
                },
            ],
        },
    )
    .unwrap();

    // PublicAgentCard ONLY exposes public_discoverable surfaces and never private paths/agents
    let card = export_public_agent_card(&dir_host, now).unwrap();
    verify_public_agent_card(&card, now).unwrap();
    assert_eq!(card.public_surfaces.len(), 1);
    assert_eq!(card.public_surfaces[0].surface_id, "public-catalog");
    let card_json = serde_json::to_string(&card).unwrap();
    assert!(!card_json.contains("private-browser"));
    assert!(!card_json.contains(dir_host.to_string_lossy().as_ref()));

    // Wire encoding roundtrip (`A2KN` magic)
    let wire = encode_knock_wire(&knock_disabled).unwrap();
    assert!(wire.starts_with(b"A2KN"));

    // Knocking a non-public surface -> SurfaceNotPublic
    let knock_priv = create_signed_knock(
        &dir_stranger,
        "Stranger Alice",
        "Let me in private browser",
        StandardSurfaceKind::ControlledAgent,
        "private-browser",
        "scrape",
        true,
        now,
    )
    .unwrap();
    assert_eq!(
        receive_knock(&dir_host, knock_priv, now).unwrap(),
        KnockReceiveOutcome::SurfaceNotPublic
    );

    // Valid knock accepted
    let res = receive_knock(&dir_host, knock_disabled, now).unwrap();
    let knock_id = match res {
        KnockReceiveOutcome::Accepted { knock_id } => knock_id,
        other => panic!("expected Accepted, got {other:?}"),
    };

    // Immediate second knock from same fingerprint -> RateLimited
    let knock_fast = create_signed_knock(
        &dir_stranger,
        "Stranger Alice",
        "Ping again immediately",
        StandardSurfaceKind::Data,
        "public-catalog",
        "read catalog",
        true,
        "2026-12-20T01:00:10Z",
    )
    .unwrap();
    assert_eq!(
        receive_knock(&dir_host, knock_fast, "2026-12-20T01:00:10Z").unwrap(),
        KnockReceiveOutcome::RateLimited
    );

    // Owner promotes stranger to Friend with scoped ACL
    let summary = decide_knock(
        &dir_host,
        &knock_id,
        KnockDecision::PromoteFriend {
            label: Some("Alice Partner".into()),
            policy: PeerPolicy {
                allowed_surface_kinds: vec![StandardSurfaceKind::Data],
                allowed_surface_ids: vec!["public-catalog".into()],
                approval_mode: PeerApprovalMode::AutoReadOnly,
                max_calls: Some(5),
                used_calls: 0,
                max_bytes: None,
                used_bytes: 0,
                expires_at: None,
                label: Some("Alice Partner".into()),
            },
        },
        now,
    )
    .unwrap();
    assert_eq!(summary.assigned_circle, Some(TrustCircle::Friend));
    let meta = load_peer_metadata(&dir_host, "org-stranger");
    assert_eq!(meta.circle, TrustCircle::Friend);

    // Spammer knocks -> owner blocks -> subsequent knocks are SILENTLY DROPPED and never queued
    let spam_knock = create_signed_knock(
        &dir_spammer,
        "Spam Bot",
        "Buy now",
        StandardSurfaceKind::Data,
        "public-catalog",
        "spam",
        true,
        now,
    )
    .unwrap();
    let spam_id = match receive_knock(&dir_host, spam_knock, now).unwrap() {
        KnockReceiveOutcome::Accepted { knock_id } => knock_id,
        other => panic!("expected Accepted, got {other:?}"),
    };
    decide_knock(
        &dir_host,
        &spam_id,
        KnockDecision::Block {
            reason: Some("spam".into()),
        },
        now,
    )
    .unwrap();
    assert_eq!(list_blocked_peers(&dir_host).unwrap().len(), 1);

    let spam_knock2 = create_signed_knock(
        &dir_spammer,
        "Spam Bot 2",
        "Still spamming",
        StandardSurfaceKind::Data,
        "public-catalog",
        "spam",
        true,
        "2026-12-20T02:00:00Z",
    )
    .unwrap();
    assert_eq!(
        receive_knock(&dir_host, spam_knock2, "2026-12-20T02:00:00Z").unwrap(),
        KnockReceiveOutcome::SilentlyBlocked
    );
    assert!(list_pending_knocks(&dir_host).unwrap().is_empty());

    // Unblock works cleanly
    assert!(unblock_peer(&dir_host, "org-spammer").unwrap());
    assert!(list_blocked_peers(&dir_host).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// 4. Local Controlled Egress Policy Proxy: Anti-SSRF / Anti-LAN / Anti-DNS-Rebinding
//    + Isolated Profile Validator + Deterministic Output Credential Redaction
// ---------------------------------------------------------------------------

struct MockDnsResolver {
    records: BTreeMap<String, Vec<IpAddr>>,
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Some(ips) = self.records.get(host) {
            Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, "mock nxdomain"))
        }
    }
}

#[derive(Default)]
struct RecordingAuditSink {
    events: Mutex<Vec<EgressBlockedEvent>>,
}

impl EgressAuditSink for RecordingAuditSink {
    fn record_egress_blocked(&self, event: EgressBlockedEvent) {
        self.events.lock().unwrap().push(event);
    }
}

async fn send_raw_proxy_request(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn local_egress_proxy_blocks_ssrf_lan_dns_rebinding_and_control_port_with_audit() {
    let mut records: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    // Simulate DNS Rebinding: allowlisted domains resolve to forbidden private / loopback / cloud metadata / IPv4-mapped IPv6 IPs
    records.insert(
        "rebind-loopback.example.com".into(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    );
    records.insert(
        "rebind-v6loop.example.com".into(),
        vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
    );
    records.insert(
        "rebind-rfc1918-10.example.com".into(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
    );
    records.insert(
        "rebind-rfc1918-172.example.com".into(),
        vec![IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))],
    );
    records.insert(
        "rebind-rfc1918-192.example.com".into(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
    );
    records.insert(
        "rebind-metadata.example.com".into(),
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    records.insert(
        "rebind-v4mapped.example.com".into(),
        vec![IpAddr::V6("::ffff:192.168.1.1".parse().unwrap())],
    );
    records.insert(
        "rebind-mixed.example.com".into(),
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), // second record is private -> MUST still reject!
        ],
    );

    let resolver: Arc<dyn DnsResolver> = Arc::new(MockDnsResolver { records });
    let audit = Arc::new(RecordingAuditSink::default());
    let mut forbidden_ports = BTreeSet::new();
    forbidden_ports.insert(41234);

    let policy =
        EgressPolicy::strict_allowlist("web-reader", vec!["*.example.com".into()], forbidden_ports);

    // Direct policy validator checks for ALL rebinding targets
    for (host, port) in [
        ("rebind-loopback.example.com", 41234),
        ("rebind-loopback.example.com", 443),
        ("rebind-v6loop.example.com", 443),
        ("rebind-rfc1918-10.example.com", 443),
        ("rebind-rfc1918-172.example.com", 443),
        ("rebind-rfc1918-192.example.com", 443),
        ("rebind-metadata.example.com", 80),
        ("rebind-v4mapped.example.com", 443),
        ("rebind-mixed.example.com", 443),
        ("evil.attacker.org", 443),
        ("127.0.0.1", 41234),
        ("192.168.1.1", 80),
        ("169.254.169.254", 80),
        ("[::1]", 443),
        ("2130706433", 80), // decimal integer IPv4 for 127.0.0.1
        ("0x7f000001", 80), // hex IPv4 for 127.0.0.1
    ] {
        assert!(
            validate_and_resolve_egress(host, port, &policy, resolver.as_ref())
                .await
                .is_err(),
            "expected egress block for {host}:{port}"
        );
    }

    // Live LocalEgressProxy TCP checks
    let proxy = LocalEgressProxy::start(policy, resolver, Some(audit.clone()))
        .await
        .unwrap();
    let basic_auth = BASE64_STD.encode(format!("a2a:{}", proxy.auth_token()));

    // 1. Missing Proxy-Authorization -> 407
    let resp_unauth = send_raw_proxy_request(
        proxy.addr(),
        "CONNECT rebind-metadata.example.com:443 HTTP/1.1\r\nHost: rebind-metadata.example.com:443\r\n\r\n",
    )
    .await;
    assert!(
        resp_unauth.starts_with("HTTP/1.1 407"),
        "got: {resp_unauth}"
    );

    // 2. Non-allowlisted domain -> 403 + egress.blocked audit
    let resp_evil = send_raw_proxy_request(
        proxy.addr(),
        &format!(
            "CONNECT evil.attacker.org:443 HTTP/1.1\r\nHost: evil.attacker.org:443\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
        ),
    )
    .await;
    assert!(resp_evil.starts_with("HTTP/1.1 403"), "got: {resp_evil}");

    // 3. DNS Rebinding to AWS metadata 169.254.169.254 -> 403 + egress.blocked audit
    let resp_meta = send_raw_proxy_request(
        proxy.addr(),
        &format!(
            "GET http://rebind-metadata.example.com/latest/meta-data/ HTTP/1.1\r\nHost: rebind-metadata.example.com\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
        ),
    )
    .await;
    assert!(resp_meta.starts_with("HTTP/1.1 403"), "got: {resp_meta}");

    // 4. DNS Rebinding to Control API port 41234 -> 403 + audit with local_control_api_port_blocked
    let resp_ctrl = send_raw_proxy_request(
        proxy.addr(),
        &format!(
            "CONNECT rebind-loopback.example.com:41234 HTTP/1.1\r\nHost: rebind-loopback.example.com:41234\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
        ),
    )
    .await;
    assert!(resp_ctrl.starts_with("HTTP/1.1 403"), "got: {resp_ctrl}");

    let events = audit.events.lock().unwrap().clone();
    assert!(
        events.len() >= 3,
        "expected >=3 egress.blocked audit events, got {}",
        events.len()
    );
    assert!(events
        .iter()
        .any(|e| e.reason == "local_control_api_port_blocked"));
    assert!(events.iter().any(|e| e.reason.contains("cloud_metadata")));
    assert!(events.iter().any(|e| e.reason == "domain_not_in_allowlist"));

    proxy.shutdown();
}

#[test]
fn isolated_profile_validator_and_deterministic_credential_redaction_hold() {
    // Reject default browser directories across Linux / macOS / Windows
    for bad in [
        "/home/alice/.config/google-chrome/Default",
        "/home/alice/.config/chromium",
        "/home/alice/.mozilla/firefox/abc.default",
        "/Users/alice/Library/Application Support/Google/Chrome",
        "/Users/alice/Library/Safari",
        "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data",
        "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Edge\\User Data",
        "/",
    ] {
        assert!(
            validate_isolated_profile_dir(Path::new(bad), None).is_err(),
            "expected default browser/system path to be rejected: {bad}"
        );
    }

    // Dedicated isolated directory passes
    let good = fresh_dir("isolated-browser-profile");
    assert!(validate_isolated_profile_dir(&good, None).is_ok());

    // Deterministic text + JSON credential redaction
    let raw = concat!(
        "URL: https://cdn.example.com/file.bin\n",
        "Cookie: sid=super-secret-cookie-999\n",
        "Set-Cookie: auth=top-secret; HttpOnly\n",
        "Authorization: Bearer tok_live_secret_123456\n",
        "JWT: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.signature12345\n",
        "Key: sk-1234567890abcdefghijklmnop\n"
    );
    let (clean, count) = redact_sensitive_output(raw);
    assert!(count >= 5, "expected >=5 redactions, got {count}");
    assert!(clean.contains("https://cdn.example.com/file.bin"));
    assert!(!clean.contains("super-secret-cookie-999"));
    assert!(!clean.contains("top-secret"));
    assert!(!clean.contains("tok_live_secret_123456"));
    assert!(!clean.contains("signature12345"));
    assert!(!clean.contains("sk-1234567890abcdefghijklmnop"));

    let mut payload = json!({
        "url": "https://cdn.example.com/file.bin",
        "cookie": "sid=leak",
        "nested": {
            "access_token": "secret-access",
            "note": "Authorization: Bearer nested_secret_987"
        }
    });
    let jcount = redact_json_value(&mut payload);
    assert!(jcount >= 3);
    assert_eq!(payload["cookie"], "[REDACTED]");
    assert_eq!(payload["nested"]["access_token"], "[REDACTED]");
    assert!(!payload["nested"]["note"]
        .as_str()
        .unwrap()
        .contains("nested_secret_987"));
}

// ---------------------------------------------------------------------------
// 5. Sealed Drop AEAD Tamper / Reorder / Truncation + Node C Blind Upload Security
// ---------------------------------------------------------------------------

#[test]
fn sealed_drop_aead_rejects_1byte_tamper_chunk_reorder_truncation_and_claim_mismatch() {
    let key = [0x42u8; 32];
    let claim_id = "drop-test-claim-0001";
    // 3 chunks at 1024-byte chunk size
    let plaintext: Vec<u8> = (0..(1024 * 2 + 500)).map(|i| (i % 251) as u8).collect();
    let (sealed, sha_plain, sha_cipher, chunks) =
        encrypt_sealed_bytes(claim_id, &key, 1024, &plaintext).unwrap();
    assert_eq!(chunks, 3);
    assert!(sealed.starts_with(b"A2SD"));

    // Valid decrypt roundtrip
    let (dec, dec_sha_plain, dec_sha_cipher) =
        decrypt_sealed_bytes(claim_id, &key, &sealed).unwrap();
    assert_eq!(dec, plaintext);
    assert_eq!(dec_sha_plain, sha_plain);
    assert_eq!(dec_sha_cipher, sha_cipher);

    // 1. Flip 1 byte in ciphertext -> MUST FAIL
    let mut tampered = sealed.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(decrypt_sealed_bytes(claim_id, &key, &tampered).is_err());

    // 2. Wrong claim_id -> MUST FAIL (AAD binding)
    assert!(decrypt_sealed_bytes("drop-other-claim-9999", &key, &sealed).is_err());

    // 3. Wrong key -> MUST FAIL
    let mut wrong_key = key;
    wrong_key[0] ^= 0xff;
    assert!(decrypt_sealed_bytes(claim_id, &wrong_key, &sealed).is_err());

    // 4. Reorder chunk 0 and chunk 1 -> MUST FAIL (chunk_index AAD binding)
    let hdr_len = 21;
    let c0_len = u32::from_be_bytes([
        sealed[hdr_len],
        sealed[hdr_len + 1],
        sealed[hdr_len + 2],
        sealed[hdr_len + 3],
    ]) as usize;
    let c0_frame_end = hdr_len + 5 + c0_len;
    let c1_len = u32::from_be_bytes([
        sealed[c0_frame_end],
        sealed[c0_frame_end + 1],
        sealed[c0_frame_end + 2],
        sealed[c0_frame_end + 3],
    ]) as usize;
    let c1_frame_end = c0_frame_end + 5 + c1_len;
    let mut reordered = Vec::with_capacity(sealed.len());
    reordered.extend_from_slice(&sealed[..hdr_len]);
    reordered.extend_from_slice(&sealed[c0_frame_end..c1_frame_end]);
    reordered.extend_from_slice(&sealed[hdr_len..c0_frame_end]);
    reordered.extend_from_slice(&sealed[c1_frame_end..]);
    assert!(decrypt_sealed_bytes(claim_id, &key, &reordered).is_err());

    // 5. Truncate final chunk -> MUST FAIL (missing final marker)
    assert!(decrypt_sealed_bytes(claim_id, &key, &sealed[..c1_frame_end]).is_err());
}

async fn http_put_raw(addr: SocketAddr, path: &str, token: &str, body: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let header = format!(
        "PUT {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp).await;
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn local_drop_storage_enforces_single_use_upload_owner_binding_quota_and_ttl() {
    let drop_dir = fresh_dir("drop-root");
    let storage =
        Arc::new(LocalDropStorage::new(drop_dir, None, 1024 * 1024, 65_536, 300).unwrap());
    let bound = storage.start_upload_server("127.0.0.1:0").await.unwrap();

    let now_dt = time::OffsetDateTime::now_utc();
    let now = now_dt
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let future = (now_dt + time::Duration::hours(2))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let slot = storage
        .create_slot("org-initiator", 8192, 300, &now)
        .await
        .unwrap();

    // Encrypt payload locally
    let key = [0x99u8; 32];
    let plaintext = b"ZERO_KNOWLEDGE_SENSITIVE_DOCUMENT_CONTENT";
    let (sealed, _, expected_sha_cipher, _) =
        encrypt_sealed_bytes(&slot.claim_id, &key, 1024, plaintext).unwrap();

    // 1. Wrong upload token -> 403
    let r_bad_tok = http_put_raw(
        bound,
        &format!("/drop/{}", slot.claim_id),
        "wrong-token",
        &sealed,
    )
    .await;
    assert!(r_bad_tok.starts_with("HTTP/1.1 403"), "got: {r_bad_tok}");

    // 2. Valid one-time PUT -> 200 OK
    let r_ok = http_put_raw(
        bound,
        &format!("/drop/{}", slot.claim_id),
        &slot.upload_token,
        &sealed,
    )
    .await;
    assert!(r_ok.starts_with("HTTP/1.1 200"), "got: {r_ok}");

    // 3. Replaying the same upload_token -> 409 Conflict (already consumed!)
    let r_replay = http_put_raw(
        bound,
        &format!("/drop/{}", slot.claim_id),
        &slot.upload_token,
        &sealed,
    )
    .await;
    assert!(r_replay.starts_with("HTTP/1.1 409"), "got: {r_replay}");

    // 4. Disk ciphertext NEVER contains plaintext
    let on_disk = std::fs::read(storage.slot_file_path(&slot.claim_id).unwrap()).unwrap();
    assert!(on_disk.starts_with(b"A2SD"));
    assert!(!on_disk
        .windows(b"ZERO_KNOWLEDGE".len())
        .any(|w| w == b"ZERO_KNOWLEDGE"));

    // 5. Non-owner (`org-node-b` or `org-intruder`) cannot stat / claim / delete -> PolicyDenied
    assert_eq!(
        storage
            .stat_slot(&slot.claim_id, "org-node-b", &now)
            .await
            .unwrap_err(),
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        storage
            .claim_slot(&slot.claim_id, "org-node-b", 0, None, false, &now)
            .await
            .unwrap_err(),
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        storage
            .delete_slot(&slot.claim_id, "org-node-b", &now)
            .await
            .unwrap_err(),
        ErrorCode::PolicyDenied
    );

    // 6. Owner stats & claims successfully and sha256_cipher matches
    let st = storage
        .stat_slot(&slot.claim_id, "org-initiator", &now)
        .await
        .unwrap();
    assert_eq!(st.status, DropSlotStatus::SealedReady);
    assert_eq!(
        st.sha256_cipher.as_deref(),
        Some(expected_sha_cipher.as_str())
    );

    let claimed = storage
        .claim_slot(&slot.claim_id, "org-initiator", 0, None, true, &now)
        .await
        .unwrap();
    assert!(claimed.deleted);
    let raw_cipher = BASE64_STD.decode(&claimed.ciphertext_b64).unwrap();
    let (dec, _, _) = decrypt_sealed_bytes(&slot.claim_id, &key, &raw_cipher).unwrap();
    assert_eq!(dec, plaintext);

    // 7. Oversized upload hits 413 hard cutoff
    let small_slot = storage
        .create_slot("org-initiator", 64, 300, &now)
        .await
        .unwrap();
    let r_big = http_put_raw(
        bound,
        &format!("/drop/{}", small_slot.claim_id),
        &small_slot.upload_token,
        &[0xAAu8; 256],
    )
    .await;
    assert!(r_big.starts_with("HTTP/1.1 413"), "got: {r_big}");

    // 8. TTL purge deletes expired slot
    let exp_slot = storage
        .create_slot("org-initiator", 1024, 60, &now)
        .await
        .unwrap();
    let purged = storage.purge_expired(&future).await;
    assert!(purged >= 1);
    let exp_view = storage
        .stat_slot(&exp_slot.claim_id, "org-initiator", &future)
        .await
        .unwrap();
    assert_eq!(exp_view.status, DropSlotStatus::Expired);
    assert!(storage
        .claim_slot(&exp_slot.claim_id, "org-initiator", 0, None, false, &future)
        .await
        .is_err());

    storage.shutdown();
}

// ---------------------------------------------------------------------------
// 6. Async Job Engine State Machine & Bilateral Cancellation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn async_job_manager_supports_progress_and_bilateral_task_abort() {
    let mgr = Arc::new(AsyncJobManager::new(None));
    let (rec, mut cancel_rx) = mgr.create_job(
        AsyncJobKind::Transfer,
        "trace-cancel-test",
        "org-initiator",
        "sealed_drop -> node-c",
    );
    assert_eq!(rec.state, AsyncJobState::Queued);

    let mgr_task = Arc::clone(&mgr);
    let job_id = rec.job_id.clone();
    let handle = tokio::spawn(async move {
        mgr_task.set_state(&job_id, AsyncJobState::Running, "streaming");
        mgr_task.update_progress(&job_id, 512, Some(2048), 1024, "streaming", None);
        let _ = cancel_rx.changed().await;
    });
    mgr.attach_abort_handle(&rec.job_id, handle.abort_handle());

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let cancelled = mgr
        .cancel_job(&rec.job_id, Some("org-initiator"))
        .expect("cancel job");
    assert_eq!(cancelled.state, AsyncJobState::Cancelled);

    // Non-owner cannot cancel someone else's job
    let (rec2, _rx2) = mgr.create_job(
        AsyncJobKind::ControlledAgent,
        "trace-other",
        "org-alice",
        "operate",
    );
    assert!(mgr.cancel_job(&rec2.job_id, Some("org-intruder")).is_err());
}

// ---------------------------------------------------------------------------
// 7. Review Regression Guards (P1-1, P1-2, P1-3 & P2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_review_regression_guards_egress_redaction_async_cap_knock_replay_and_drop_quota() {
    // P1-2a: Single-line JSON survives inline header redaction cleanly as valid JSON
    let json_line = r#"{"url":"https://cdn.example.com/a.bin","note":"Authorization: Bearer super_secret_tok_999","cookie_hdr":"Cookie: sid=999; auth=888","ok":true}"#;
    let (clean_json, redactions) = redact_sensitive_output(json_line);
    assert!(redactions >= 2, "expected >=2 redactions, got {redactions}");
    assert!(!clean_json.contains("super_secret_tok_999"));
    assert!(!clean_json.contains("sid=999"));
    let parsed: Value = serde_json::from_str(&clean_json)
        .unwrap_or_else(|e| panic!("redacted JSON must remain valid: {e} ({clean_json})"));
    assert_eq!(parsed["url"], "https://cdn.example.com/a.bin");
    assert_eq!(parsed["ok"], true);

    // P1-2b: IPv6 transition ranges (Local-Use NAT64, SIIT, 6to4, Teredo), Zone IDs,
    // HTTPS without CONNECT, and CL+TE request smuggling are hard-blocked
    let mut records: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    records.insert(
        "nat64-local.example.com".into(),
        vec![IpAddr::V6("64:ff9b:1::1".parse().unwrap())],
    );
    records.insert(
        "siit.example.com".into(),
        vec![IpAddr::V6("::ffff:0:127.0.0.1".parse().unwrap())],
    );
    records.insert(
        "sixtofour.example.com".into(),
        vec![IpAddr::V6("2002:7f00:0001::1".parse().unwrap())],
    );
    records.insert(
        "teredo.example.com".into(),
        vec![IpAddr::V6("2001:0000:4136:e378::1".parse().unwrap())],
    );
    let resolver: Arc<dyn DnsResolver> = Arc::new(MockDnsResolver { records });
    let policy =
        EgressPolicy::strict_allowlist("hardened", vec!["*.example.com".into()], BTreeSet::new());
    for host in [
        "nat64-local.example.com",
        "siit.example.com",
        "sixtofour.example.com",
        "teredo.example.com",
        "[fe80::1%eth0]",
        "fe80::1%25eth0",
    ] {
        assert!(
            validate_and_resolve_egress(host, 443, &policy, resolver.as_ref())
                .await
                .is_err(),
            "expected egress block for {host}"
        );
    }

    let proxy = LocalEgressProxy::start(policy, resolver, None)
        .await
        .unwrap();
    let basic_auth = BASE64_STD.encode(format!("a2a:{}", proxy.auth_token()));

    // Plain HTTP proxy rejects `https://` absolute URI (must use CONNECT)
    let r_https_plain = send_raw_proxy_request(
        proxy.addr(),
        &format!(
            "GET https://ok.example.com/secret HTTP/1.1\r\nHost: ok.example.com\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
        ),
    )
    .await;
    assert!(
        r_https_plain.starts_with("HTTP/1.1 400"),
        "expected 400 for https absolute URI without CONNECT, got: {r_https_plain}"
    );

    // Plain HTTP proxy rejects CL + TE request smuggling ambiguity
    let r_smuggle = send_raw_proxy_request(
        proxy.addr(),
        &format!(
            "POST http://ok.example.com/upload HTTP/1.1\r\nHost: ok.example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
        ),
    )
    .await;
    assert!(
        r_smuggle.starts_with("HTTP/1.1 400"),
        "expected 400 for CL+TE smuggling, got: {r_smuggle}"
    );
    proxy.shutdown();

    // P1-3: AsyncJobManager enforces bounded active capacity (fail-closed)
    let mgr = AsyncJobManager::new(None);
    let mut created_ids = Vec::new();
    for i in 0..MAX_ACTIVE_ASYNC_JOBS {
        let (rec, _rx) = mgr
            .try_create_job(
                AsyncJobKind::Transfer,
                format!("trace-{i}"),
                "org-caller",
                "transfer",
            )
            .expect("within active limit");
        created_ids.push(rec.job_id);
    }
    assert_eq!(
        mgr.try_create_job(
            AsyncJobKind::Transfer,
            "trace-overflow",
            "org-caller",
            "transfer"
        )
        .unwrap_err(),
        ErrorCode::PolicyDenied
    );
    // Completing 1 job frees an active slot immediately
    mgr.complete_job(&created_ids[0], json!({"ok": true}), None);
    assert!(mgr
        .try_create_job(
            AsyncJobKind::Transfer,
            "trace-after-free",
            "org-caller",
            "transfer"
        )
        .is_ok());

    // P2: Knock replay guard rejects replayed rejected knock_id & stale created_at
    let now = "2026-12-20T01:00:00Z";
    let dir_host = init_node("replay-host", "org-rhost", "host");
    let dir_stranger = init_node("replay-stranger", "org-rstranger", "stranger");
    save_doorbell_config(
        &dir_host,
        DoorbellConfig {
            version: 1,
            enabled: true,
            public_relay_hint: None,
            cooldown_secs: 10,
            max_pending: 64,
            public_surfaces: vec![PublicSurfaceEntry {
                surface_kind: StandardSurfaceKind::Data,
                surface_id: "pub".into(),
                title: "Pub".into(),
                summary: "Pub".into(),
                public_discoverable: true,
            }],
        },
    )
    .unwrap();
    let knock = create_signed_knock(
        &dir_stranger,
        "Replay Tester",
        "Knock 1",
        StandardSurfaceKind::Data,
        "pub",
        "test",
        false,
        now,
    )
    .unwrap();
    let kid = match receive_knock(&dir_host, knock.clone(), now).unwrap() {
        KnockReceiveOutcome::Accepted { knock_id } => knock_id,
        other => panic!("expected Accepted, got {other:?}"),
    };
    decide_knock(&dir_host, &kid, KnockDecision::Reject { reason: None }, now).unwrap();
    // Replay the exact same knock after cooldown -> MUST FAIL!
    assert!(receive_knock(&dir_host, knock, "2026-12-20T01:01:00Z").is_err());
    // Stale knock (>5 min old) -> MUST FAIL!
    let stale_knock = create_signed_knock(
        &dir_stranger,
        "Replay Tester",
        "Stale",
        StandardSurfaceKind::Data,
        "pub",
        "test",
        false,
        "2026-12-20T00:40:00Z",
    )
    .unwrap();
    assert!(receive_knock(&dir_host, stale_knock, now).is_err());

    // P2: Truncated upload marks slot Deleted and frees quota immediately
    let drop_dir = fresh_dir("drop-trunc");
    let storage = Arc::new(LocalDropStorage::new(drop_dir, None, 4096, 2048, 300).unwrap());
    let bound = storage.start_upload_server("127.0.0.1:0").await.unwrap();
    let now_live = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let s1 = storage
        .create_slot("org-owner", 2048, 300, &now_live)
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(bound).await.unwrap();
    let req = format!(
        "PUT /drop/{} HTTP/1.1\r\nHost: {bound}\r\nAuthorization: Bearer {}\r\nContent-Length: 500\r\nConnection: close\r\n\r\nhello",
        s1.claim_id, s1.upload_token
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut resp = Vec::new();
    let _ = tcp.read_to_end(&mut resp).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 400"), "got: {resp_str}");
    let st = storage
        .stat_slot(&s1.claim_id, "org-owner", &now_live)
        .await
        .unwrap();
    assert_eq!(st.status, DropSlotStatus::Deleted);
    storage.shutdown();
}

#[tokio::test]
async fn p1_1_peer_approval_mode_and_multi_root_data_acl_enforced_end_to_end() {
    use a2a_runtime::{
        complete_remote_call, prepare_remote_call, BoundReferenceOracle, NodeServer,
        OracleClientConfig, OracleIssuer, ReferenceOracle, ReferenceOracleConfig,
        RevocationOracleRouter, StorageDropExecutor, SurfaceExecutionRequest, SurfaceExecutor,
        SurfaceKind,
    };

    struct MultiRootMockSurface;
    #[async_trait]
    impl SurfaceExecutor for MultiRootMockSurface {
        fn kind(&self) -> SurfaceKind {
            SurfaceKind::ReadOnlyData
        }
        fn supports_request(&self, parameters: &Value) -> bool {
            matches!(
                parameters.get("op").and_then(Value::as_str),
                None | Some("list" | "read")
            )
        }
        fn data_root_aliases(&self) -> Vec<String> {
            vec!["docs".into(), "secrets".into()]
        }
        fn resolve_data_acl_target(&self, parameters: &Value) -> Option<String> {
            let path = parameters
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(".");
            for c in Path::new(path).components() {
                if let std::path::Component::Normal(s) = c {
                    if let Some(seg) = s.to_str() {
                        if !seg.is_empty() {
                            return Some(seg.to_string());
                        }
                    }
                }
            }
            None
        }
        async fn execute_surface(
            &self,
            request: &SurfaceExecutionRequest<'_>,
        ) -> Result<Value, ErrorCode> {
            let path = request
                .parameters
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(".");
            if path == "." {
                Ok(json!({
                    "operation": "list",
                    "path": ".",
                    "entries": [
                        {"name": "docs", "kind": "dir"},
                        {"name": "secrets", "kind": "dir"}
                    ]
                }))
            } else {
                Ok(json!({"operation": "read", "path": path, "content": "ok"}))
            }
        }
    }

    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let dir_srv = init_node("p11-srv", "org-srv", "srv");
    let dir_friend = init_node("p11-friend", "org-friend", "friend");

    let peer_srv = export_peer(&dir_srv, &now).unwrap();
    let peer_friend = export_peer(&dir_friend, &now).unwrap();
    import_peer(&dir_friend, &peer_srv).unwrap();
    import_peer(&dir_srv, &peer_friend).unwrap();

    update_peer_policy(
        &dir_srv,
        "org-friend",
        TrustCircle::Friend,
        Some("Friend".into()),
        Some(PeerPolicy {
            allowed_surface_kinds: vec![
                StandardSurfaceKind::Data,
                StandardSurfaceKind::StorageDrop,
            ],
            allowed_surface_ids: vec!["docs".into(), "storage_drop".into()],
            approval_mode: PeerApprovalMode::AutoReadOnly,
            max_calls: None,
            used_calls: 0,
            max_bytes: None,
            used_bytes: 0,
            expires_at: None,
            label: Some("Friend".into()),
        }),
        &now,
    )
    .unwrap();
    assert_eq!(
        load_peer_metadata(&dir_srv, "org-friend").circle,
        TrustCircle::Friend
    );

    let oracle = ReferenceOracle::new(ReferenceOracleConfig {
        listen: "127.0.0.1:0".into(),
        network_id: None,
        issuers: vec![
            OracleIssuer::from_state_dir(&dir_srv).unwrap(),
            OracleIssuer::from_state_dir(&dir_friend).unwrap(),
        ],
        proof_ttl_seconds: 60,
        admin_token: None,
        allow_non_loopback: false,
    })
    .unwrap();
    let bound_oracle: BoundReferenceOracle = oracle.bind("127.0.0.1:0").await.unwrap();
    let oracle_url = bound_oracle.query_url();
    let oracle_task = tokio::spawn(async move {
        let _ = bound_oracle.run().await;
    });

    let router = RevocationOracleRouter::from_specs(
        [oracle_url.as_str()],
        a2a_runtime::DEFAULT_NETWORK_ID.to_string(),
        OracleClientConfig {
            allow_insecure_loopback: true,
            ..OracleClientConfig::default()
        },
    )
    .unwrap();

    let drop_dir = fresh_dir("p11-drop");
    let drop_storage =
        Arc::new(LocalDropStorage::new(drop_dir, None, 65_536, 16_384, 300).unwrap());
    let server = NodeServer::load_with_executors(
        &dir_srv,
        router,
        vec![
            Arc::new(MultiRootMockSurface),
            Arc::new(StorageDropExecutor::new(drop_storage)),
        ],
    )
    .unwrap();

    let send = |params: Value| {
        let dir_f = dir_friend.clone();
        let now_s = now.clone();
        let srv = &server;
        async move {
            let params_str = serde_json::to_string(&params).unwrap();
            let prepared = prepare_remote_call(
                &dir_f,
                Some("org-srv"),
                "cap-org-srv-a2a-node",
                "resource.read",
                "a2a://org-srv.local",
                &params_str,
                &now_s,
            )
            .unwrap();
            let reply_wire = srv.handle_wire(&prepared.envelope_wire, &now_s).await;
            complete_remote_call(&dir_f, &prepared, &reply_wire, &now_s)
        }
    };

    // 1. Multi-root `list "."` under AutoReadOnly succeeds AND filters out unauthorized `secrets`!
    let list_res = send(json!({"op": "list", "path": "."})).await.unwrap();
    let entries = list_res.result["data"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "docs");

    // 2. Accessing unauthorized root `secrets/key.txt` -> PolicyDenied!
    assert!(send(json!({"op": "read", "path": "secrets/key.txt"}))
        .await
        .is_err());

    // 3. Accessing authorized root `docs/readme.md` -> succeeds!
    assert!(send(json!({"op": "read", "path": "docs/readme.md"}))
        .await
        .is_ok());

    // 4. Side-effecting `drop.create` under AutoReadOnly requires HumanApprovalGate -> fails closed when no gate attached!
    assert!(
        send(json!({"op": "drop.create", "max_bytes": 1024, "ttl_secs": 60}))
            .await
            .is_err()
    );

    // 5. Switch friend to AlwaysAsk -> even read-only `docs/readme.md` fails closed without approval gate!
    update_peer_policy(
        &dir_srv,
        "org-friend",
        TrustCircle::Friend,
        Some("Friend".into()),
        Some(PeerPolicy {
            allowed_surface_kinds: vec![StandardSurfaceKind::Data],
            allowed_surface_ids: vec!["docs".into()],
            approval_mode: PeerApprovalMode::AlwaysAsk,
            max_calls: None,
            used_calls: 0,
            max_bytes: None,
            used_bytes: 0,
            expires_at: None,
            label: Some("Friend".into()),
        }),
        &now,
    )
    .unwrap();
    assert!(send(json!({"op": "read", "path": "docs/readme.md"}))
        .await
        .is_err());

    oracle_task.abort();
}
