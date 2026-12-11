pub mod mdoc;

use base64::Engine;
use ciborium::Value as CborValue;

fn cbor_map_get<'a>(value: &'a CborValue, key: &str) -> Option<&'a CborValue> {
    value
        .as_map()?
        .iter()
        .find_map(|(entry_key, value)| (entry_key.as_text()? == key).then_some(value))
}

fn decode_cbor(bytes: &[u8]) -> Option<CborValue> {
    ciborium::from_reader(bytes).ok()
}

fn cbor_to_json(value: &CborValue) -> Option<serde_json::Value> {
    use serde_json::Value as JsonValue;

    Some(match value {
        CborValue::Integer(value) => {
            let integer = i128::from(*value);
            JsonValue::Number(serde_json::Number::from_f64(integer as f64)?)
        }
        CborValue::Bytes(bytes) => {
            JsonValue::Array(bytes.iter().map(|byte| (*byte).into()).collect())
        }
        CborValue::Float(value) => JsonValue::Number(serde_json::Number::from_f64(*value)?),
        CborValue::Text(value) => JsonValue::String(value.clone()),
        CborValue::Bool(value) => JsonValue::Bool(*value),
        CborValue::Null => JsonValue::Null,
        CborValue::Tag(24, value) => {
            let bytes = value.as_bytes()?;
            cbor_to_json(&decode_cbor(bytes)?)?
        }
        CborValue::Tag(_, value) => cbor_to_json(value)?,
        CborValue::Array(values) => JsonValue::Array(
            values
                .iter()
                .map(cbor_to_json)
                .collect::<Option<Vec<_>>>()?,
        ),
        CborValue::Map(values) => JsonValue::Object(
            values
                .iter()
                .map(|(key, value)| Some((key.as_text()?.to_string(), cbor_to_json(value)?)))
                .collect::<Option<serde_json::Map<_, _>>>()?,
        ),
        _ => return None,
    })
}

fn datetime_unix_timestamp(value: &CborValue) -> Option<i64> {
    match value {
        CborValue::Text(value) => chrono::DateTime::parse_from_rfc3339(value)
            .ok()
            .map(|v| v.timestamp()),
        CborValue::Tag(0, value) => datetime_unix_timestamp(value),
        CborValue::Tag(1, value) => match value.as_ref() {
            CborValue::Integer(seconds) => i64::try_from(i128::from(*seconds)).ok(),
            CborValue::Float(seconds) if seconds.is_finite() => Some(seconds.trunc() as i64),
            _ => None,
        },
        _ => None,
    }
}

fn namespaces_to_json_map(
    namespaces: &CborValue,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    namespaces
        .as_map()?
        .iter()
        .map(|(namespace, entries)| {
            let namespace = namespace.as_text()?.to_string();
            let elements = entries
                .as_array()?
                .iter()
                .map(|entry| {
                    let CborValue::Tag(_, encoded) = entry else {
                        return None;
                    };
                    let CborValue::Bytes(encoded) = encoded.as_ref() else {
                        return None;
                    };
                    let decoded = decode_cbor(encoded)?;
                    let identifier = cbor_map_get(&decoded, "elementIdentifier")?
                        .as_text()?
                        .to_string();
                    let value = cbor_to_json(cbor_map_get(&decoded, "elementValue")?)?;
                    Some((identifier, value))
                })
                .collect::<Option<serde_json::Map<_, _>>>()?;
            Some((namespace, serde_json::Value::Object(elements)))
        })
        .collect()
}

/// Convert an mdoc payload into a JSON claims object, including its expiration timestamp.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn mdoc_as_json_representation(payload: String) -> Option<String> {
    let decoder = if payload.contains('=') {
        base64::prelude::BASE64_URL_SAFE
    } else {
        base64::prelude::BASE64_URL_SAFE_NO_PAD
    };
    let decoded = decoder.decode(&payload).ok()?;
    let mdoc = decode_cbor(&decoded)?;
    let issuer_auth = cbor_map_get(&mdoc, "issuerAuth")?
        .as_array()?
        .get(2)?
        .as_bytes()?;
    let issuer_auth = decode_cbor(issuer_auth)?;
    let CborValue::Tag(24, encoded_issuer_auth) = issuer_auth else {
        return None;
    };
    let issuer_auth = decode_cbor(encoded_issuer_auth.as_bytes()?)?;
    let valid_until = cbor_map_get(&issuer_auth, "validityInfo")?;
    let valid_until = datetime_unix_timestamp(cbor_map_get(valid_until, "validUntil")?)?;
    let namespaces = cbor_map_get(&mdoc, "nameSpaces")?;
    let mut claims = namespaces_to_json_map(namespaces)?;
    claims.insert("exp".to_string(), valid_until.into());
    serde_json::to_string(&serde_json::Value::Object(claims)).ok()
}

#[derive(Debug, uniffi::Error)]
pub enum SigningError {
    FailedToSign,
    InvalidSecret,
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!("{self:?}"))
    }
}

impl std::error::Error for SigningError {}

/// A signer callback owned by this dynamic library.
#[uniffi::export(with_foreign)]
pub trait SignatureCreator: Send + Sync {
    fn alg(&self) -> String;
    fn sign(&self, bytes: Vec<u8>) -> Result<Vec<u8>, SigningError>;
}

#[cfg(target_arch = "arm")]
#[used]
static _KEEP_EH_FRAME_STUBS: [unsafe extern "C" fn(); 2] = [
    kapun_util_rust::__register_frame,
    kapun_util_rust::__deregister_frame,
];

uniffi::setup_scaffolding!();
