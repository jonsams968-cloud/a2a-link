use crate::{validate_ijson, DigestValidationError};
use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::collections::HashSet;
use std::fmt;

#[derive(Debug)]
pub enum StrictJsonError {
    Syntax(serde_json::Error),
    UnsafeNumber(DigestValidationError),
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(error) => write!(f, "strict I-JSON rejected input: {error}"),
            Self::UnsafeNumber(error) => write!(f, "strict I-JSON rejected number: {error}"),
        }
    }
}

impl std::error::Error for StrictJsonError {}

pub fn parse_strict_ijson(bytes: &[u8]) -> Result<Value, StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = deserializer
        .deserialize_any(StrictValueVisitor)
        .map_err(StrictJsonError::Syntax)?;
    deserializer.end().map_err(StrictJsonError::Syntax)?;
    validate_ijson(&value).map_err(StrictJsonError::UnsafeNumber)?;
    Ok(value)
}

#[derive(Clone, Copy)]
struct StrictValueVisitor;

impl<'de> DeserializeSeed<'de> for StrictValueVisitor {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an I-JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value).map_or_else(|| Ok(Value::Null), |number| Ok(Value::Number(number)))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Value::String(value.into()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(StrictValueVisitor)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(A::Error::custom(format!("duplicate object key: {key}")));
            }
            values.insert(key, map.next_value_seed(StrictValueVisitor)?);
        }
        Ok(Value::Object(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recursively_rejects_duplicate_keys() {
        let duplicate = br#"{"parameters":{"outer":{"duplicated":1,"duplicated":2}}}"#;
        assert!(parse_strict_ijson(duplicate).is_err());
        assert!(parse_strict_ijson(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_ijson(br#"{"parameters":{"outer":{"unique":1}}}"#).is_ok());
    }

    #[test]
    fn rejects_non_ijson_numbers() {
        assert!(parse_strict_ijson(b"1e0").is_err());
        assert!(parse_strict_ijson(b"9007199254740992").is_err());
    }
}
