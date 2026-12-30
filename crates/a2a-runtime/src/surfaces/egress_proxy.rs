//! Deterministic Local Controlled Egress Policy Proxy (`egress_proxy.rs`).
//!
//! Enforces network-layer anti-SSRF, anti-LAN, and anti-DNS-Rebinding guardrails
//! for both the Controlled Agent Surface (Node A) and the Native HTTP/HTTPS
//! Transfer Surface (Node B):
//! - Listens exclusively on `127.0.0.1:<ephemeral_port>`.
//! - Requires per-execution one-time random `Proxy-Authorization` credentials
//!   verified in constant time.
//! - Strict domain allowlist (`example.com`, `*.example.com`); empty allowlist
//!   fails closed (denies all outbound).
//! - Rejects bare IP literals (including IPv4, IPv6, IPv4-mapped IPv6, and
//!   numeric/hex/octal shorthand encodings).
//! - Resolves DNS first, validates EVERY returned IP against all private/LAN,
//!   loopback, CGNAT, link-local/cloud-metadata, multicast, reserved, ULA, and
//!   IPv4-mapped IPv6 ranges, and connects directly to the validated IP (never
//!   re-resolves the hostname, eliminating TOCTOU DNS Rebinding).
//! - Explicitly refuses connections to the local A2A-Link Control API port and
//!   emits an `egress.blocked` audit event for every denied outbound attempt.

use crate::support::{constant_time_eq, hex_encode};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use url::Url;
use zeroize::Zeroizing;

const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const PROXY_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Structured audit payload emitted whenever an outbound request is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressBlockedEvent {
    pub profile_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub reason: String,
    pub resolved_ips: Vec<String>,
}

/// Audit sink notified on every blocked outbound egress attempt.
pub trait EgressAuditSink: Send + Sync {
    fn record_egress_blocked(&self, event: EgressBlockedEvent);
}

/// Pluggable DNS resolver trait (default uses system resolver; tests can inject
/// deterministic resolvers to simulate DNS Rebinding).
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// Production DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let iter = tokio::net::lookup_host((host, port)).await?;
        Ok(iter.collect())
    }
}

/// Return `true` if `host` is any IP literal or numeric/hex/octal IPv4 shorthand.
pub fn is_bare_ip_literal(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Any host containing `:` or `%` (including IPv6 literals with Zone IDs
    // such as `[fe80::1%eth0]` or `fe80::1%25eth0`) is rejected as a bare IP/zone literal.
    if trimmed.contains(':') || trimmed.contains('%') {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if IpAddr::from_str(unbracketed).is_ok() {
        return true;
    }
    // Reject single-integer / hex / octal / dotted numeric IPv4 tricks
    // such as `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`.
    let cleaned = unbracketed.trim_end_matches('.');
    if cleaned.is_empty() {
        return false;
    }
    let parts: Vec<&str> = cleaned.split('.').collect();
    parts.len() <= 4 && parts.iter().all(|p| is_numeric_ip_part(p))
}

fn is_numeric_ip_part(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        part.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Inspect an IPv4 address and return the rejection reason if it is NOT a
/// globally routable unicast public IPv4 address.
pub fn forbidden_ipv4_reason(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _d] = ip.octets();
    if a == 0 {
        return Some("ipv4_unspecified_or_current_net");
    }
    if a == 10 {
        return Some("ipv4_rfc1918_private");
    }
    if a == 100 && (64..=127).contains(&b) {
        return Some("ipv4_cgnat_shared");
    }
    if a == 127 {
        return Some("ipv4_loopback");
    }
    if a == 169 && b == 254 {
        return Some("ipv4_link_local_or_cloud_metadata");
    }
    if a == 172 && (16..=31).contains(&b) {
        return Some("ipv4_rfc1918_private");
    }
    if a == 192 && b == 0 && c == 0 {
        return Some("ipv4_ietf_protocol_assignments");
    }
    if (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return Some("ipv4_documentation");
    }
    if a == 192 && b == 168 {
        return Some("ipv4_rfc1918_private");
    }
    if a == 198 && (18..=19).contains(&b) {
        return Some("ipv4_benchmarking");
    }
    if (224..=239).contains(&a) {
        return Some("ipv4_multicast");
    }
    if a >= 240 {
        return Some("ipv4_reserved_or_broadcast");
    }
    None
}

/// Inspect any IP address and return the rejection reason if it is private,
/// loopback, link-local, cloud-metadata, CGNAT, multicast, reserved, ULA, or
/// an IPv4-mapped/NAT64 IPv6 embedding a forbidden IPv4 address.
pub fn forbidden_egress_ip_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => forbidden_ipv4_reason(v4),
        IpAddr::V6(v6) => forbidden_ipv6_reason(v6),
    }
}

fn forbidden_ipv6_reason(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_unspecified() {
        return Some("ipv6_unspecified");
    }
    if ip.is_loopback() {
        return Some("ipv6_loopback");
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return Some(match forbidden_ipv4_reason(mapped) {
            Some(_) => "ipv4_mapped_ipv6_forbidden_range",
            None => return None,
        });
    }
    let segs = ip.segments();
    // IPv4-compatible IPv6 `::a.b.c.d`
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if forbidden_ipv4_reason(embedded).is_some() {
            return Some("ipv4_compatible_ipv6_forbidden_range");
        }
    }
    // Well-known NAT64 prefix `64:ff9b::/96`
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if forbidden_ipv4_reason(embedded).is_some() {
            return Some("nat64_embedded_forbidden_ipv4");
        }
    }
    // Local-Use NAT64 prefix `64:ff9b:1::/48` (RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Some("ipv6_local_use_nat64");
    }
    // SIIT IPv4-translated `::ffff:0:0:0/96` (RFC 2765)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return Some("ipv6_siit_ipv4_translated");
    }
    // 6to4 transition tunnel `2002::/16` (can embed arbitrary private/loopback IPv4)
    if segs[0] == 0x2002 {
        return Some("ipv6_6to4_transition");
    }
    // Teredo tunneling `2001:0000::/32` (RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return Some("ipv6_teredo_transition");
    }
    // ULA `fc00::/7`
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Some("ipv6_ula_private");
    }
    // Link-local `fe80::/10`
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Some("ipv6_link_local");
    }
    // Multicast `ff00::/8`
    if (segs[0] & 0xff00) == 0xff00 {
        return Some("ipv6_multicast");
    }
    // Documentation `2001:db8::/32`
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return Some("ipv6_documentation");
    }
    // Site-local deprecated `fec0::/10`
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Some("ipv6_site_local");
    }
    None
}

/// Normalize and validate a domain pattern for `allowed_domains`.
pub fn validate_domain_pattern(raw: &str) -> Result<String, String> {
    let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return Err(format!("invalid domain pattern `{raw}`"));
    }
    if normalized
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "domain pattern `{raw}` contains invalid characters"
        ));
    }
    let check_host = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if check_host.is_empty() || check_host.contains('*') || is_bare_ip_literal(check_host) {
        return Err(format!(
            "domain pattern `{raw}` must be a domain or `*.domain`, not an IP literal or bare wildcard"
        ));
    }
    for label in check_host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid DNS label `{label}` in `{raw}`"));
        }
    }
    Ok(normalized)
}

/// Return `true` iff `host` matches one of `allowed_domains` (fail-closed when
/// `allowed_domains` is empty).
pub fn domain_matches_allowlist(host: &str, allowed_domains: &[String]) -> bool {
    if allowed_domains.is_empty() {
        return false;
    }
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 253 || is_bare_ip_literal(&norm) {
        return false;
    }
    if norm.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    for pattern in allowed_domains {
        let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(base) = pat.strip_prefix("*.") {
            if base.is_empty() {
                continue;
            }
            let suffix = format!(".{base}");
            if norm.ends_with(&suffix) && norm.len() > suffix.len() {
                return true;
            }
        } else if norm == pat {
            return true;
        }
    }
    false
}

/// Configuration for [`EgressPolicy`] validation and [`LocalEgressProxy`].
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub profile_id: String,
    pub allowed_domains: Vec<String>,
    /// When `true` (used by TransferEngine for arbitrary public HTTP/HTTPS
    /// URLs), any valid public domain is permitted while all LAN/loopback/SSRF
    /// IP checks still strictly apply. ControlledAgent ALWAYS keeps this `false`.
    pub allow_any_public_domain: bool,
    /// Explicitly blocked loopback ports (e.g. local A2A-Link Control API port).
    pub forbidden_control_ports: BTreeSet<u16>,
    /// Test-only escape hatch allowing loopback IP literals (never enabled in
    /// production defaults).
    pub allow_loopback_for_test: bool,
}

impl EgressPolicy {
    pub fn strict_allowlist(
        profile_id: impl Into<String>,
        allowed_domains: Vec<String>,
        forbidden_control_ports: BTreeSet<u16>,
    ) -> Self {
        Self {
            profile_id: profile_id.into(),
            allowed_domains,
            allow_any_public_domain: false,
            forbidden_control_ports,
            allow_loopback_for_test: false,
        }
    }

    pub fn public_transfer(
        forbidden_control_ports: BTreeSet<u16>,
        allow_loopback_for_test: bool,
    ) -> Self {
        Self {
            profile_id: "transfer".into(),
            allowed_domains: Vec::new(),
            allow_any_public_domain: true,
            forbidden_control_ports,
            allow_loopback_for_test,
        }
    }
}

/// Validate target `(host, port)` against `policy`, resolve DNS via `resolver`,
/// and validate EVERY resolved IP address before returning validated
/// [`SocketAddr`] targets.
pub async fn validate_and_resolve_egress(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
    resolver: &dyn DnsResolver,
) -> Result<Vec<SocketAddr>, (String, Vec<String>)> {
    let trimmed = host.trim();
    if trimmed.is_empty() || port == 0 {
        return Err(("invalid_target_host_or_port".into(), Vec::new()));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    // 1. Check bare IP literal.
    if is_bare_ip_literal(trimmed) {
        if let Ok(ip) = IpAddr::from_str(unbracketed) {
            if ip.is_loopback() && policy.forbidden_control_ports.contains(&port) {
                return Err((
                    "local_control_api_port_blocked".into(),
                    vec![ip.to_string()],
                ));
            }
            if policy.allow_loopback_for_test && ip.is_loopback() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            if let Some(reason) = forbidden_egress_ip_reason(ip) {
                return Err((
                    format!("bare_ip_literal_blocked:{reason}"),
                    vec![ip.to_string()],
                ));
            }
        }
        return Err((
            "bare_ip_literal_blocked".into(),
            vec![unbracketed.to_string()],
        ));
    }

    // 2. Reject `localhost` and `.localhost` explicitly unless test loopback enabled.
    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if (lower == "localhost" || lower.ends_with(".localhost")) && !policy.allow_loopback_for_test {
        if policy.forbidden_control_ports.contains(&port) {
            return Err(("local_control_api_port_blocked".into(), Vec::new()));
        }
        return Err(("localhost_blocked".into(), Vec::new()));
    }

    // 3. Domain allowlist check (fail-closed when !allow_any_public_domain).
    if !policy.allow_any_public_domain && !domain_matches_allowlist(&lower, &policy.allowed_domains)
    {
        return Err(("domain_not_in_allowlist".into(), Vec::new()));
    }

    // 4. DNS resolution + dual verification on EVERY resolved IP (anti-DNS-Rebinding).
    let resolved = resolver
        .resolve(&lower, port)
        .await
        .map_err(|_| ("dns_resolution_failed".to_string(), Vec::new()))?;
    if resolved.is_empty() {
        return Err(("dns_no_records".into(), Vec::new()));
    }

    let resolved_strs: Vec<String> = resolved.iter().map(|a| a.ip().to_string()).collect();
    for addr in &resolved {
        let ip = addr.ip();
        if ip.is_loopback() && policy.forbidden_control_ports.contains(&port) {
            return Err(("local_control_api_port_blocked".into(), resolved_strs));
        }
        if policy.allow_loopback_for_test && ip.is_loopback() {
            continue;
        }
        if let Some(reason) = forbidden_egress_ip_reason(ip) {
            return Err((format!("dns_resolved_forbidden_ip:{reason}"), resolved_strs));
        }
    }

    Ok(resolved)
}

/// Running loopback HTTP + `CONNECT` policy-enforcing outbound proxy.
pub struct LocalEgressProxy {
    addr: SocketAddr,
    auth_token: Zeroizing<String>,
    shutdown_tx: watch::Sender<bool>,
    blocked_count: Arc<AtomicU64>,
    allowed_count: Arc<AtomicU64>,
}

impl LocalEgressProxy {
    pub async fn start(
        policy: EgressPolicy,
        resolver: Arc<dyn DnsResolver>,
        audit_sink: Option<Arc<dyn EgressAuditSink>>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut raw_token = [0u8; 24];
        OsRng.fill_bytes(&mut raw_token);
        let auth_token = Zeroizing::new(hex_encode(&raw_token));
        let expected_basic =
            Zeroizing::new(BASE64_STD.encode(format!("a2a:{}", auth_token.as_str())));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let blocked_count = Arc::new(AtomicU64::new(0));
        let allowed_count = Arc::new(AtomicU64::new(0));

        let blocked_ref = Arc::clone(&blocked_count);
        let allowed_ref = Arc::clone(&allowed_count);
        let policy = Arc::new(policy);
        let token_clone = auth_token.clone();

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    _ = async {
                        loop {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                            if shutdown_rx.changed().await.is_err() {
                                return;
                            }
                        }
                    } => {
                        return;
                    }
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let policy = Arc::clone(&policy);
                let resolver = Arc::clone(&resolver);
                let audit_sink = audit_sink.clone();
                let expected_basic = expected_basic.clone();
                let expected_bearer = token_clone.clone();
                let blocked_ref = Arc::clone(&blocked_ref);
                let allowed_ref = Arc::clone(&allowed_ref);
                tokio::spawn(async move {
                    let _ = handle_proxy_connection(
                        stream,
                        policy,
                        resolver,
                        audit_sink,
                        expected_basic.as_str(),
                        expected_bearer.as_str(),
                        blocked_ref,
                        allowed_ref,
                    )
                    .await;
                });
            }
        });

        Ok(Self {
            addr,
            auth_token,
            shutdown_tx,
            blocked_count,
            allowed_count,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn auth_token(&self) -> &str {
        self.auth_token.as_str()
    }

    pub fn proxy_url(&self) -> String {
        format!("http://a2a:{}@{}", self.auth_token.as_str(), self.addr)
    }

    /// Environment variables to inject into a controlled subprocess (both
    /// uppercase and lowercase variants, plus empty `NO_PROXY` to prevent bypass).
    pub fn proxy_env_vars(&self) -> Vec<(String, String)> {
        let url = self.proxy_url();
        vec![
            ("HTTP_PROXY".into(), url.clone()),
            ("HTTPS_PROXY".into(), url.clone()),
            ("ALL_PROXY".into(), url.clone()),
            ("http_proxy".into(), url.clone()),
            ("https_proxy".into(), url.clone()),
            ("all_proxy".into(), url),
            ("NO_PROXY".into(), String::new()),
            ("no_proxy".into(), String::new()),
        ]
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::SeqCst)
    }

    pub fn allowed_count(&self) -> u64 {
        self.allowed_count.load(Ordering::SeqCst)
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for LocalEgressProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_connection(
    mut client: TcpStream,
    policy: Arc<EgressPolicy>,
    resolver: Arc<dyn DnsResolver>,
    audit_sink: Option<Arc<dyn EgressAuditSink>>,
    expected_basic: &str,
    expected_bearer: &str,
    blocked_count: Arc<AtomicU64>,
    allowed_count: Arc<AtomicU64>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_PROXY_HEADER_BYTES {
            write_proxy_error(
                &mut client,
                431,
                "Request Header Fields Too Large",
                "headers_too_large",
            )
            .await?;
            return Ok(());
        }
        let n = match tokio::time::timeout(PROXY_IO_TIMEOUT, client.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            write_proxy_error(&mut client, 400, "Bad Request", "invalid_utf8_headers").await?;
            return Ok(());
        }
    };
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        write_proxy_error(&mut client, 400, "Bad Request", "malformed_request_line").await?;
        return Ok(());
    }

    let mut proxy_auth: Option<&str> = None;
    let mut other_headers: Vec<(&str, &str)> = Vec::new();
    let mut content_length_count: usize = 0;
    let mut has_transfer_encoding = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth = Some(v_trim);
            } else if k_trim.eq_ignore_ascii_case("proxy-connection")
                || k_trim.eq_ignore_ascii_case("connection")
            {
                continue;
            } else {
                if k_trim.eq_ignore_ascii_case("content-length") {
                    content_length_count += 1;
                } else if k_trim.eq_ignore_ascii_case("transfer-encoding") {
                    has_transfer_encoding = true;
                }
                other_headers.push((k_trim, v_trim));
            }
        }
    }

    // Reject HTTP request smuggling framing ambiguities (CL+TE or duplicate CL).
    if (content_length_count > 0 && has_transfer_encoding) || content_length_count > 1 {
        write_proxy_error(&mut client, 400, "Bad Request", "ambiguous_framing_headers").await?;
        return Ok(());
    }

    // Constant-time per-execution Proxy-Authorization verification.
    if !verify_proxy_auth(proxy_auth, expected_basic, expected_bearer) {
        let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"a2a-egress-proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        client.write_all(resp.as_bytes()).await?;
        client.flush().await?;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority(target, 443) else {
            write_proxy_error(&mut client, 400, "Bad Request", "invalid_connect_authority").await?;
            return Ok(());
        };
        match validate_and_resolve_egress(&host, port, &policy, resolver.as_ref()).await {
            Ok(addrs) => {
                let mut upstream = match tokio::time::timeout(
                    PROXY_IO_TIMEOUT,
                    TcpStream::connect(addrs[0]),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    _ => {
                        write_proxy_error(
                            &mut client,
                            502,
                            "Bad Gateway",
                            "upstream_connect_failed",
                        )
                        .await?;
                        return Ok(());
                    }
                };
                allowed_count.fetch_add(1, Ordering::SeqCst);
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                let trailing = &buf[header_end + 4..];
                if !trailing.is_empty() {
                    upstream.write_all(trailing).await?;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                Ok(())
            }
            Err((reason, resolved_ips)) => {
                blocked_count.fetch_add(1, Ordering::SeqCst);
                if let Some(ref sink) = audit_sink {
                    sink.record_egress_blocked(EgressBlockedEvent {
                        profile_id: policy.profile_id.clone(),
                        target_host: host,
                        target_port: port,
                        reason: reason.clone(),
                        resolved_ips,
                    });
                }
                write_proxy_error(&mut client, 403, "Forbidden", &reason).await
            }
        }
    } else {
        // Plain HTTP proxy request with absolute-URI target (HTTPS MUST use CONNECT).
        let Ok(parsed_url) = Url::parse(target) else {
            write_proxy_error(&mut client, 400, "Bad Request", "invalid_proxy_url").await?;
            return Ok(());
        };
        if parsed_url.scheme() == "https" {
            write_proxy_error(&mut client, 400, "Bad Request", "https_requires_connect").await?;
            return Ok(());
        }
        if parsed_url.scheme() != "http" {
            write_proxy_error(&mut client, 403, "Forbidden", "unsupported_scheme").await?;
            return Ok(());
        }
        let Some(host) = parsed_url.host_str() else {
            write_proxy_error(&mut client, 400, "Bad Request", "missing_url_host").await?;
            return Ok(());
        };
        let port = parsed_url.port_or_known_default().unwrap_or(80);
        match validate_and_resolve_egress(host, port, &policy, resolver.as_ref()).await {
            Ok(addrs) => {
                let mut upstream = match tokio::time::timeout(
                    PROXY_IO_TIMEOUT,
                    TcpStream::connect(addrs[0]),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    _ => {
                        write_proxy_error(
                            &mut client,
                            502,
                            "Bad Gateway",
                            "upstream_connect_failed",
                        )
                        .await?;
                        return Ok(());
                    }
                };
                allowed_count.fetch_add(1, Ordering::SeqCst);
                let mut path_and_query = parsed_url.path().to_string();
                if let Some(q) = parsed_url.query() {
                    path_and_query.push('?');
                    path_and_query.push_str(q);
                }
                // Always overwrite any client-supplied Host header with the
                // authoritative validated host[:port] from `parsed_url`.
                let host_hdr = match parsed_url.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
                let mut req_head =
                    format!("{method} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\n");
                for (k, v) in &other_headers {
                    if k.eq_ignore_ascii_case("host") {
                        continue;
                    }
                    req_head.push_str(k);
                    req_head.push_str(": ");
                    req_head.push_str(v);
                    req_head.push_str("\r\n");
                }
                req_head.push_str("Connection: close\r\n\r\n");
                upstream.write_all(req_head.as_bytes()).await?;
                let trailing = &buf[header_end + 4..];
                if !trailing.is_empty() {
                    upstream.write_all(trailing).await?;
                }
                upstream.flush().await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                Ok(())
            }
            Err((reason, resolved_ips)) => {
                blocked_count.fetch_add(1, Ordering::SeqCst);
                if let Some(ref sink) = audit_sink {
                    sink.record_egress_blocked(EgressBlockedEvent {
                        profile_id: policy.profile_id.clone(),
                        target_host: host.to_string(),
                        target_port: port,
                        reason: reason.clone(),
                        resolved_ips,
                    });
                }
                write_proxy_error(&mut client, 403, "Forbidden", &reason).await
            }
        }
    }
}

fn verify_proxy_auth(header: Option<&str>, expected_basic: &str, expected_bearer: &str) -> bool {
    let Some(raw) = header else {
        return false;
    };
    if let Some(token) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    {
        return constant_time_eq(token.trim().as_bytes(), expected_basic.as_bytes());
    }
    if let Some(token) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        return constant_time_eq(token.trim().as_bytes(), expected_bearer.as_bytes());
    }
    false
}

fn parse_authority(target: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        let host = trimmed[..=end].to_string();
        let rest = &trimmed[end + 1..];
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if rest.is_empty() {
            default_port
        } else {
            return None;
        };
        Some((host, port))
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        Some((h.to_string(), port))
    } else {
        Some((trimmed.to_string(), default_port))
    }
}

async fn write_proxy_error(
    stream: &mut TcpStream,
    status: u16,
    phrase: &str,
    reason: &str,
) -> io::Result<()> {
    let body = serde_json::to_vec(&json!({
        "error": "egress_blocked",
        "reason": reason,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}
