use bigdecimal::BigDecimal;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::fmt;
use std::str::FromStr;

pub const SPEC_PACKAGE_VERSION: &str = "0.2.1";
pub const DIGEST_DOMAIN: &str = "a2a-operation-digest/v0.2";
pub const SUPPORTED_NORMALIZATION_VERSIONS: &[&str] = &["postgres-ledger/v1.0.0"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskClass {
    A,
    B,
    C,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffect {
    None,
    Reversible,
    Compensatable,
    Irreversible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    #[serde(rename = "resource.read")]
    Read,
    #[serde(rename = "resource.prepare")]
    Prepare,
    #[serde(rename = "resource.commit")]
    Commit,
    #[serde(rename = "resource.compensate")]
    Compensate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityChain {
    pub org_id: String,
    pub principal_id: String,
    pub harness_id: String,
    pub instance_id: String,
    pub key_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointRef {
    pub org_id: String,
    pub harness_id: String,
    pub instance_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub count: u32,
    pub window_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizedConstraints {
    pub max_cost: DecimalString,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub currency: Option<()>,
    pub max_effect_count: u32,
    pub rate_limit: RateLimit,
    pub data_scope: String,
    pub regions: Vec<String>,
    pub max_delegation_depth: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationPlan {
    pub plan_id: String,
    pub prepare_action: Option<Action>,
    pub commit_action: Action,
    pub compensate_action: Option<Action>,
    pub compensation_kind: CompensationKind,
    pub compensation_deadline: Option<String>,
    pub irreversibility_notice: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompensationKind {
    None,
    Automatic,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationDigestInput {
    pub digest_domain: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub trace_id: String,
    pub task_id: String,
    pub caller: IdentityChain,
    pub resource_org_id: String,
    pub executor: EndpointRef,
    pub resource: String,
    pub operation: Action,
    pub parameters: Value,
    pub risk_class: RiskClass,
    pub side_effect: SideEffect,
    pub normalized_constraints: NormalizedConstraints,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub compensation_plan: Option<CompensationPlan>,
    pub normalization_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestValidationError {
    InvalidDomain,
    InvalidResource,
    InvalidNormalizationVersion,
    UnsafeJsonNumber,
    InvalidRiskProfile,
    InvalidConstraints(&'static str),
    InvalidDecimal(String),
}

impl fmt::Display for DigestValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain => write!(f, "unsupported digest domain"),
            Self::InvalidResource => write!(f, "dangerous resource must be exact"),
            Self::InvalidNormalizationVersion => write!(f, "normalization_version is required"),
            Self::UnsafeJsonNumber => write!(f, "parameters contain a non-I-JSON number"),
            Self::InvalidRiskProfile => write!(f, "A-class side effect must be none or reversible"),
            Self::InvalidConstraints(message) => {
                write!(f, "invalid normalized constraints: {message}")
            }
            Self::InvalidDecimal(value) => write!(f, "invalid normalized decimal: {value}"),
        }
    }
}

impl std::error::Error for DigestValidationError {}

impl OperationDigestInput {
    pub fn validate(&self) -> Result<(), DigestValidationError> {
        if self.digest_domain != DIGEST_DOMAIN {
            return Err(DigestValidationError::InvalidDomain);
        }
        if !self.resource.starts_with("a2a://")
            || self.resource.contains('*')
            || self.resource.trim().is_empty()
        {
            return Err(DigestValidationError::InvalidResource);
        }
        if self.caller.key_epoch == 0 {
            return Err(DigestValidationError::InvalidConstraints(
                "key_epoch must be >= 1",
            ));
        }
        if self.normalized_constraints.max_effect_count == 0 {
            return Err(DigestValidationError::InvalidConstraints(
                "max_effect_count must be >= 1",
            ));
        }
        if self.normalized_constraints.max_delegation_depth > 2 {
            return Err(DigestValidationError::InvalidConstraints(
                "max_delegation_depth must be <= 2",
            ));
        }
        if self.normalized_constraints.rate_limit.count == 0
            || self.normalized_constraints.rate_limit.window_seconds == 0
        {
            return Err(DigestValidationError::InvalidConstraints(
                "rate_limit count/window_seconds must be >= 1",
            ));
        }
        if !SUPPORTED_NORMALIZATION_VERSIONS.contains(&self.normalization_version.as_str()) {
            return Err(DigestValidationError::InvalidNormalizationVersion);
        }
        if self.risk_class == RiskClass::A
            && !matches!(self.side_effect, SideEffect::None | SideEffect::Reversible)
        {
            return Err(DigestValidationError::InvalidRiskProfile);
        }
        validate_ijson(&self.parameters)
    }

    pub fn normalize(&mut self) {
        self.normalized_constraints.regions.sort();
        self.normalized_constraints.regions.dedup();
    }

    pub fn normalized(mut self) -> Self {
        self.normalize();
        self
    }
}

pub fn validate_ijson(value: &Value) -> Result<(), DigestValidationError> {
    match value {
        Value::Number(number) => {
            let safe_signed = number
                .as_i64()
                .is_some_and(|n| (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&n));
            let safe_unsigned = number.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991);
            if !safe_signed && !safe_unsigned {
                return Err(DigestValidationError::UnsafeJsonNumber);
            }
        }
        Value::Array(values) => {
            for item in values {
                validate_ijson(item)?;
            }
        }
        Value::Object(values) => {
            for item in values.values() {
                validate_ijson(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecimalString(String);

impl DecimalString {
    pub fn new(value: impl Into<String>) -> Result<Self, DigestValidationError> {
        let value = value.into();
        let normalized = Self::normalize(&value)?;
        Ok(Self(normalized))
    }

    pub fn normalize(value: &str) -> Result<String, DigestValidationError> {
        if value.is_empty()
            || value.contains(['e', 'E', '+', ' '])
            || value.starts_with('.')
            || value.ends_with('.')
        {
            return Err(DigestValidationError::InvalidDecimal(value.into()));
        }
        let (negative, unsigned) = value
            .strip_prefix('-')
            .map_or((false, value), |v| (true, v));
        let mut parts = unsigned.split('.');
        let integer = parts.next().unwrap_or_default();
        let fraction = parts.next();
        if parts.next().is_some()
            || integer.is_empty()
            || !integer.bytes().all(|b| b.is_ascii_digit())
            || (integer.len() > 1 && integer.starts_with('0'))
            || fraction
                .is_some_and(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(DigestValidationError::InvalidDecimal(value.into()));
        }
        let integer = integer.trim_start_matches('0');
        let integer = if integer.is_empty() { "0" } else { integer };
        let fraction = fraction
            .map(|part| part.trim_end_matches('0'))
            .unwrap_or_default();
        let is_zero = integer == "0" && fraction.is_empty();
        let mut normalized = String::new();
        if negative && !is_zero {
            normalized.push('-');
        }
        normalized.push_str(integer);
        if !fraction.is_empty() {
            normalized.push('.');
            normalized.push_str(fraction);
        }
        Ok(normalized)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn checked_add(&self, other: &Self) -> Result<Self, DigestValidationError> {
        let left = BigDecimal::from_str(&self.0)
            .map_err(|_| DigestValidationError::InvalidDecimal(self.0.clone()))?;
        let right = BigDecimal::from_str(&other.0)
            .map_err(|_| DigestValidationError::InvalidDecimal(other.0.clone()))?;
        Self::new((left + right).to_string())
    }

    pub fn cmp_value(&self, other: &Self) -> std::cmp::Ordering {
        fn parts(value: &DecimalString) -> (bool, &str, &str) {
            let negative = value.0.starts_with('-');
            let unsigned = value.0.trim_start_matches('-');
            let mut split = unsigned.split('.');
            (
                negative,
                split.next().unwrap_or("0"),
                split.next().unwrap_or(""),
            )
        }
        fn compare_absolute(left: &DecimalString, right: &DecimalString) -> std::cmp::Ordering {
            let (_, left_integer, left_fraction) = parts(left);
            let (_, right_integer, right_fraction) = parts(right);
            left_integer
                .len()
                .cmp(&right_integer.len())
                .then_with(|| left_integer.cmp(right_integer))
                .then_with(|| {
                    let width = left_fraction.len().max(right_fraction.len());
                    left_fraction
                        .bytes()
                        .chain(std::iter::repeat(b'0'))
                        .take(width)
                        .cmp(
                            right_fraction
                                .bytes()
                                .chain(std::iter::repeat(b'0'))
                                .take(width),
                        )
                })
        }
        match (parts(self).0, parts(other).0) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => compare_absolute(self, other).reverse(),
            (false, false) => compare_absolute(self, other),
        }
    }
}

impl fmt::Display for DecimalString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for DecimalString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl<'de> Deserialize<'de> for DecimalString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}
