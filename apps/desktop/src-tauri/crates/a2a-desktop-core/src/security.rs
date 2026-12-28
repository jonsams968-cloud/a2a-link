use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::{Host, Url};
use zeroize::Zeroizing;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SecurityValidationError {
    #[error("control URL must not be empty")]
    EmptyUrl,
    #[error("invalid control URL: {0}")]
    InvalidUrl(String),
    #[error("control URL must use http:// scheme for local loopback")]
    UnsupportedScheme,
    #[error("control URL must not contain credentials")]
    CredentialsNotAllowed,
    #[error("control URL must not contain path, query, or fragment")]
    PathOrQueryNotAllowed,
    #[error("control URL must specify an explicit port")]
    PortRequired,
    #[error(
        "only loopback IP addresses (127.0.0.1 or [::1]) are permitted to prevent token leakage"
    )]
    NonLoopbackHost,
    #[error("control bearer token must not be empty")]
    EmptyToken,
    #[error("control bearer token contains invalid characters")]
    InvalidTokenChars,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedControlUrl {
    base_url: String,
    host_header: String,
    port: u16,
}

impl ValidatedControlUrl {
    pub fn as_str(&self) -> &str {
        &self.base_url
    }

    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn endpoint(&self, path_and_query: &str) -> String {
        debug_assert!(path_and_query.starts_with('/'));
        format!("{}{}", self.base_url, path_and_query)
    }
}

impl fmt::Debug for ValidatedControlUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedControlUrl")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl fmt::Display for ValidatedControlUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base_url)
    }
}

/// Validates that `raw` points strictly to a local loopback IP (`127.0.0.1` or `[::1]`)
/// over plain `http://` with an explicit port and no credentials, query, fragment, or sub-path.
pub fn validate_loopback_control_url(
    raw: &str,
) -> Result<ValidatedControlUrl, SecurityValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SecurityValidationError::EmptyUrl);
    }

    let parsed =
        Url::parse(trimmed).map_err(|err| SecurityValidationError::InvalidUrl(err.to_string()))?;

    if parsed.scheme() != "http" {
        return Err(SecurityValidationError::UnsupportedScheme);
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityValidationError::CredentialsNotAllowed);
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SecurityValidationError::PathOrQueryNotAllowed);
    }

    let path = parsed.path();
    if !path.is_empty() && path != "/" {
        return Err(SecurityValidationError::PathOrQueryNotAllowed);
    }

    let port = parsed.port().ok_or(SecurityValidationError::PortRequired)?;
    if port == 0 {
        return Err(SecurityValidationError::PortRequired);
    }

    let (canonical_host, ip): (String, IpAddr) = match parsed.host() {
        Some(Host::Ipv4(v4)) if v4 == Ipv4Addr::LOCALHOST => (v4.to_string(), IpAddr::V4(v4)),
        Some(Host::Ipv6(v6)) if v6 == Ipv6Addr::LOCALHOST => (format!("[{v6}]"), IpAddr::V6(v6)),
        // Reject DNS names (including `localhost` and external domains) and non-loopback IPs
        // to eliminate DNS rebinding, `/etc/hosts` tampering, and accidental remote token leaks.
        _ => return Err(SecurityValidationError::NonLoopbackHost),
    };
    debug_assert!(ip.is_loopback());

    let host_header = format!("{canonical_host}:{port}");
    let base_url = format!("http://{host_header}");
    Ok(ValidatedControlUrl {
        base_url,
        host_header,
        port,
    })
}

/// Bearer token held exclusively in Rust backend memory with zeroization on drop.
/// Never implements `Serialize` or `Display` to avoid accidental logging or IPC leakage.
#[derive(Clone)]
pub struct ControlToken {
    inner: Zeroizing<String>,
}

impl ControlToken {
    pub fn parse(raw: &str) -> Result<Self, SecurityValidationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SecurityValidationError::EmptyToken);
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SecurityValidationError::InvalidTokenChars);
        }
        Ok(Self {
            inner: Zeroizing::new(trimmed.to_owned()),
        })
    }

    pub fn bearer_header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.inner.as_str()))
    }
}

impl fmt::Debug for ControlToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControlToken([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_strict_loopback_urls() {
        let v4 = validate_loopback_control_url("http://127.0.0.1:41234/").unwrap();
        assert_eq!(v4.as_str(), "http://127.0.0.1:41234");
        assert_eq!(v4.host_header(), "127.0.0.1:41234");
        assert_eq!(v4.port(), 41234);

        let v6 = validate_loopback_control_url(" http://[::1]:5050 ").unwrap();
        assert_eq!(v6.as_str(), "http://[::1]:5050");
        assert_eq!(v6.host_header(), "[::1]:5050");
        assert_eq!(v6.port(), 5050);
    }

    #[test]
    fn rejects_non_loopback_remote_and_dns_urls() {
        assert_eq!(
            validate_loopback_control_url("http://192.168.1.10:8080"),
            Err(SecurityValidationError::NonLoopbackHost)
        );
        assert_eq!(
            validate_loopback_control_url("http://0.0.0.0:8080"),
            Err(SecurityValidationError::NonLoopbackHost)
        );
        assert_eq!(
            validate_loopback_control_url("http://evil.example:8080"),
            Err(SecurityValidationError::NonLoopbackHost)
        );
        assert_eq!(
            validate_loopback_control_url("http://localhost:8080"),
            Err(SecurityValidationError::NonLoopbackHost)
        );
        assert_eq!(
            validate_loopback_control_url("https://127.0.0.1:8080"),
            Err(SecurityValidationError::UnsupportedScheme)
        );
        assert_eq!(
            validate_loopback_control_url("http://user:pass@127.0.0.1:8080"),
            Err(SecurityValidationError::CredentialsNotAllowed)
        );
        assert_eq!(
            validate_loopback_control_url("http://127.0.0.1:8080/leak?x=1"),
            Err(SecurityValidationError::PathOrQueryNotAllowed)
        );
        assert_eq!(
            validate_loopback_control_url("http://127.0.0.1"),
            Err(SecurityValidationError::PortRequired)
        );
        assert_eq!(
            validate_loopback_control_url("http://127.0.0.1:0"),
            Err(SecurityValidationError::PortRequired)
        );
    }

    #[test]
    fn token_redacts_debug_and_rejects_control_chars() {
        let tok = ControlToken::parse("abcdef0123456789").unwrap();
        assert_eq!(format!("{tok:?}"), "ControlToken([REDACTED])");
        assert_eq!(
            ControlToken::parse("bad\r\ntoken").unwrap_err(),
            SecurityValidationError::InvalidTokenChars
        );
        assert_eq!(
            ControlToken::parse("bad token").unwrap_err(),
            SecurityValidationError::InvalidTokenChars
        );
        assert_eq!(
            ControlToken::parse("tok\u{00e9}n").unwrap_err(),
            SecurityValidationError::InvalidTokenChars
        );
        assert_eq!(
            ControlToken::parse("   ").unwrap_err(),
            SecurityValidationError::EmptyToken
        );
    }
}
