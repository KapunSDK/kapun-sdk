/* Copyright 2025 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
 */

use std::{str::FromStr, sync::Arc};

use crate::crypto::{
    base58btc_decode, base64_url_decode,
    x509::{X509Certificate, try_extract_certs},
};
use base64::{
    Engine,
    prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD},
};
use heidi_jwt::{
    Jwk, JwsHeader,
    chrono::{DateTime, Utc},
    jwt::{
        Jwt, JwtVerifier, ec_verifier_from_sec1, verifier::DefaultVerifier, verifier_for_der,
        verifier_for_jwk,
    },
    models::errors::{JwtError, PayloadError},
};
use kapun_util_rust::{log_debug, log_error, log_warn, value::Value};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Map;
use uniffi::Record;

#[uniffi::export]
pub fn parse_encoded_jwt_header(jwt: String) -> Option<String> {
    let jwt = Jwt::<Value>::from_str(&jwt).ok()?;
    serde_json::to_string_pretty(jwt.header().ok()?.claims_set()).ok()
}

#[uniffi::export]
pub fn parse_encoded_jwt_payload(jwt: String) -> Option<String> {
    let jwt = Jwt::<Value>::from_str(&jwt).ok()?;
    serde_json::to_string_pretty(jwt.payload_unverified().insecure()).ok()
}

#[uniffi::export]
pub fn parse_and_verify_encoded_jwt_payload(jwt: String) -> Option<String> {
    let jwt = Jwt::<Value>::from_str(&jwt).ok()?;
    let p = jwt
        .payload_with_verifier_from_header(&SimpleVerifier)
        .ok()?;
    serde_json::to_string_pretty(p).ok()
}

#[uniffi::export]
pub fn validate_jwt_signature(jwt: &str, jwt_type: &str) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(jwt) else {
        return false;
    };
    let public_ca = match BASE64_STANDARD.decode(PUBLIC_KEY) {
        Ok(key) => key,
        Err(_) => return false,
    };
    let Some(verifier) = ec_verifier_from_sec1(&public_ca, "P-256") else {
        return false;
    };
    let Ok(_) = jwt.verify_signature_with_verifier(verifier.as_ref()) else {
        return false;
    };
    let Ok(_) = jwt.verify(&DefaultVerifier::new(jwt_type.to_string(), vec![])) else {
        return false;
    };
    true
}

pub struct SimpleVerifier;

#[derive(Record)]
/// Generic verifier type used for JwtValidation
pub struct GenericJwtVerifier {
    /// Optional type to verify against to protected against confusion attacks
    ty: Option<String>,
    /// Validator trait to verify body/header
    jwt_validator: Option<Arc<dyn JwtValidator>>,
    /// verification at
    time_of_validity: Option<i64>,
}

#[uniffi::export(with_foreign)]
pub trait JwtValidator: Send + Sync {
    fn validate_body(&self, body: kapun_util_rust::value::Value) -> bool;
    fn validate_header(&self, header: kapun_util_rust::value::Value) -> bool;
}

impl<T: Serialize + DeserializeOwned> JwtVerifier<T> for GenericJwtVerifier {
    fn verify_time(&self, jwt: &Jwt<T>) -> Result<(), JwtError> {
        if let Some(valid_at) = self.time_of_validity {
            JwtVerifier::<T>::verify_time_at(
                self,
                jwt,
                DateTime::from_timestamp_millis(valid_at).unwrap_or(Utc::now()),
            )
        } else {
            JwtVerifier::<T>::verify_time_at(self, jwt, Utc::now())
        }
    }
    fn verify_header(&self, jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        let h: kapun_util_rust::value::Value =
            serde_json::Value::Object(jwt.header()?.into_map()).into();
        if let Some(validator) = self.jwt_validator.as_ref() {
            let validated = validator.validate_header(h);
            if !validated {
                return Err(heidi_jwt::models::errors::JwtError::Jws(
                    heidi_jwt::models::errors::JwsError::InvalidHeader(
                        "failed to validate header".to_string(),
                    ),
                ));
            }
        }
        Ok(())
    }

    fn verify_body(&self, jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        let Some(validator) = self.jwt_validator.as_ref() else {
            return Ok(());
        };
        let payload = jwt.payload_unverified();
        let payload = payload.insecure();
        let Ok(val) = serde_json::to_value(payload) else {
            return Err(JwtError::Payload(PayloadError::MissingRequiredProperty(
                "cannot check body".to_string(),
            )));
        };
        let util_value: kapun_util_rust::value::Value = val.into();
        let validate = validator.validate_body(util_value);
        if !validate {
            return Err(JwtError::Payload(PayloadError::InvalidPayload(
                "cannot check body".to_string(),
            )));
        }
        if let Some(ty) = self.ty.as_ref() {
            self.assert_type(jwt, ty)?;
        }
        Ok(())
    }
}

impl<T: Serialize + DeserializeOwned> JwtVerifier<T> for SimpleVerifier {
    fn verify_header(&self, _jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        Ok(())
    }

    fn verify_body(&self, _jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        Ok(())
    }
}

const PUBLIC_KEY: &str =
    "BB5YD+gnv9Nt34RiVpy3SC7vN7vhbnYuDAXrIuna1XtjVM1E+9/iPeuv0HLh1OFFKdBUTUOv1nBOO++UDfzGGjY=";

#[uniffi::export]
/// Get x509 Chain from JWT Header
pub fn get_x509_from_jwt(jwt: String) -> Option<Vec<X509Certificate>> {
    let jwt = Jwt::<serde_json::Value>::from_str(&jwt).ok()?;
    let header = jwt.header().ok()?;
    let jws_header: &JwsHeader = header.as_any().downcast_ref()?;
    let x5c = jws_header.x509_certificate_chain()?;

    let mut certs = vec![];
    for c in x5c {
        let cert_list = try_extract_certs(c).ok()?;
        let first = cert_list.first().cloned()?;
        certs.push(first);
    }
    Some(certs)
}

#[uniffi::export]
pub fn validate_jwt_with_pub_key(jwt: &str, pub_key: crate::crypto::x509::X509PublicKey) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(jwt) else {
        return false;
    };
    let verifier = match pub_key {
        crate::crypto::x509::X509PublicKey::P256 { x, y } => {
            let x_bytes = base64_url_decode(x);
            let y_bytes = base64_url_decode(y);
            let mut key = vec![0x04u8; 65];
            key[1..33].copy_from_slice(&x_bytes);
            key[33..].copy_from_slice(&y_bytes);
            let Some(verifier) = ec_verifier_from_sec1(&key, "P-256") else {
                return false;
            };
            verifier
        }
        crate::crypto::x509::X509PublicKey::Other { data } => {
            let Ok(verifier) = verifier_for_der(data.as_slice()) else {
                return false;
            };
            verifier
        }
    };
    // Perform full validation with signature check.
    jwt.verify_signature_with_verifier(verifier.as_ref())
        .is_ok()
}

#[uniffi::export]
pub fn validate_jwt_with_jwk(jwt: &str, jwk: Value) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(jwt) else {
        return false;
    };
    let Some(jwk) = jwk.transform::<Jwk>() else {
        return false;
    };

    let Some(verifier) = verifier_for_jwk(jwk) else {
        return false;
    };
    // Perform full validation with signature check.
    jwt.verify_signature_with_verifier(verifier.as_ref())
        .is_ok()
}
#[uniffi::export]
pub fn validate_jwt_with_jwk_and_validator(
    jwt: &str,
    jwk: Value,
    validator: GenericJwtVerifier,
) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(jwt) else {
        return false;
    };
    let Some(jwk) = jwk.transform::<Jwk>() else {
        return false;
    };

    let Some(verifier) = verifier_for_jwk(jwk) else {
        return false;
    };
    // Perform full validation with signature check.
    let signature_valid = jwt
        .verify_signature_with_verifier(verifier.as_ref())
        .is_ok();
    let jwt_valid = jwt.verify(&validator).is_ok();
    signature_valid && jwt_valid
}

#[derive(Serialize, Deserialize, uniffi::Record)]
pub struct DidVerificationDocument {
    #[serde(rename = "verificationMethod")]
    pub verification_method: Vec<VerificationMethod>,
}

impl JwtVerifier<serde_json::Value> for DidVerificationDocument {
    fn verify_header(
        &self,
        _jwt: &Jwt<serde_json::Value>,
    ) -> Result<(), heidi_jwt::models::errors::JwtError> {
        Ok(())
    }

    fn verify_body(
        &self,
        _jwt: &Jwt<serde_json::Value>,
    ) -> Result<(), heidi_jwt::models::errors::JwtError> {
        Ok(())
    }
}

#[derive(Serialize, Deserialize, uniffi::Record)]
pub struct VerificationMethod {
    pub id: String,
    pub controller: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: Option<Value>,
    #[serde(rename = "publicKeyBase58")]
    pub public_key_base58: Option<String>,
}

impl VerificationMethod {
    pub fn public_key(&self) -> Option<Jwk> {
        match self.ty.as_str() {
            "Ed25519VerificationKey2018" => {
                let b58 = self.public_key_base58.as_ref()?;

                let key_bytes = base58btc_decode(b58);

                if key_bytes.len() != 32 {
                    log_warn!("STUFF", "here1");
                    return None;
                }

                let x_b64url = BASE64_URL_SAFE_NO_PAD.encode(key_bytes);

                let mut map = Map::new();
                map.insert(
                    "kty".to_string(),
                    serde_json::Value::String("OKP".to_string()),
                );
                map.insert(
                    "crv".to_string(),
                    serde_json::Value::String("Ed25519".to_string()),
                );
                map.insert("x".to_string(), serde_json::Value::String(x_b64url));

                log_warn!("STUFF", &format!("here {:?}", Jwk::from_map(map.clone())));

                Jwk::from_map(map).ok()
            }
            "JsonWebKey2020" => self.public_key_jwk.as_ref().and_then(|key| key.transform()),
            _ => {
                log_error!("DID", &format!("Unhandled key type: {}", self.ty));
                None
            }
        }
    }
}

#[uniffi::export]
pub fn parse_did_verification_document(doc: &Value) -> Option<DidVerificationDocument> {
    doc.transform()
}

#[uniffi::export]
pub fn get_kid_from_jwt(jwt: &str) -> Option<String> {
    let j = Jwt::<serde_json::Value>::from_str(jwt).ok()?;
    let header = j.header().ok()?;
    header
        .claim("kid")
        .and_then(|a| a.as_str())
        .map(|kid| kid.to_string())
}

#[uniffi::export]
pub fn validate_jwt_with_did_document(
    jwt: &str,
    doc: DidVerificationDocument,
    validate_aud: bool,
) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(jwt) else {
        log_error!("VALIDATER", "could not parse jwt");
        return false;
    };
    let header = match jwt.header() {
        Ok(header) => header,
        Err(_) => return false,
    };
    let Some(kid) = header.claim("kid").and_then(|a| a.as_str()) else {
        log_error!("VALIDATER", "no kid");
        return false;
    };
    log_warn!("VALIDATER", &format!("kid: {}", kid));

    let Some(key) = doc.verification_method.iter().find(|vm| vm.id == kid) else {
        log_error!("VALIDATER", "no matching key found");
        return false;
    };

    let Some(jwk) = key.public_key() else {
        log_error!("VALIDATER", "failed to transform to jwk");
        return false;
    };
    let Some(verifier) = verifier_for_jwk(jwk) else {
        log_error!("VALIDATER", "could not parse jwk into key");
        return false;
    };

    let v: Box<dyn JwtVerifier<serde_json::Value>> = if validate_aud {
        Box::new(doc)
    } else {
        Box::new(SimpleVerifier)
    };

    jwt.payload_with_verifier(verifier.as_ref(), v.as_ref())
        .is_ok()
}

#[uniffi::export]
pub fn validate_jwt_with_did(jwt: &str, did: &Value) -> bool {
    let Value::Array(elements) = did else {
        log_error!("VALIDATER", "not an array");
        return false;
    };
    let Some(doc) = elements[3]
        .get("value")
        .and_then(|a| a.transform::<DidVerificationDocument>())
    else {
        log_error!("VALIDATER", "no value");
        return false;
    };
    validate_jwt_with_did_document(jwt, doc, true)
}

// Specifically for SD-JWTs and KB-JWTs
pub struct SdJwtVerifier {
    r#type: String,
}

impl SdJwtVerifier {
    pub fn new_unchecked(r#type: String) -> Self {
        Self { r#type }
    }
}

impl<T: Serialize + DeserializeOwned> JwtVerifier<T> for SdJwtVerifier {
    fn verify_header(&self, jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        self.assert_type(jwt, &self.r#type)
    }

    fn verify_body(&self, _jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        Ok(())
    }
}

pub struct KbJwtVerifier;

impl<T: Serialize + DeserializeOwned> JwtVerifier<T> for KbJwtVerifier {
    fn verify_header(&self, jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        self.assert_type(jwt, "kb+jwt")
    }

    fn verify_body(&self, _jwt: &Jwt<T>) -> Result<(), heidi_jwt::models::errors::JwtError> {
        Ok(())
    }
}

/// Validates the JWT part of the SD-JWT using the provided DID Document.
///
/// The `vc_type` parameter specifies the expected type of the SD-JWT. You should generally pass
/// "dc+sd-jwt" for the 1.0 version of the spec, and "vc+sd-jwt" for the draft versions. Only pass
/// other values if you know what you are doing.
#[uniffi::export]
pub fn validate_sd_jwt_with_did_document(
    sd_jwt_original_jwt: &str,
    doc: DidVerificationDocument,
    vc_type: &str,
) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(sd_jwt_original_jwt) else {
        log_error!("VALIDATER", "could not parse jwt");
        return false;
    };
    let header = match jwt.header() {
        Ok(header) => header,
        Err(_) => return false,
    };
    let Some(kid) = header.claim("kid").and_then(|a| a.as_str()) else {
        log_error!("VALIDATER", "no kid");
        return false;
    };
    // vc_type is logged because callers retry this with a second type on a TypeError; without it
    // the retry looks like a duplicate validation of the same credential.
    log_debug!(
        "VALIDATER",
        &format!("sd-jwt validation started: vc_type={vc_type} kid={kid}")
    );

    let Some(key) = doc.verification_method.iter().find(|vm| vm.id == kid) else {
        log_error!("VALIDATER", "no matching key found");
        return false;
    };

    let Some(jwk) = key.public_key() else {
        log_error!("VALIDATER", "failed to transform to jwk");
        return false;
    };
    let Some(verifier) = verifier_for_jwk(jwk) else {
        log_error!("VALIDATER", "could not parse jwk into key");
        return false;
    };

    if let Err(e) = jwt.payload_with_verifier(
        verifier.as_ref(),
        &SdJwtVerifier::new_unchecked(vc_type.to_string()),
    ) {
        log_error!("VALIDATER", &format!("validation failed: {e}"));
        return false;
    }

    log_debug!(
        "VALIDATER",
        &format!("sd-jwt validation succeeded: vc_type={vc_type}")
    );
    true
}

#[uniffi::export]
pub fn validate_kb_jwt_with_jwk(kb_jwt: &str, jwk: Value) -> bool {
    let Ok(jwt) = Jwt::<serde_json::Value>::from_str(kb_jwt) else {
        log_error!("VALIDATER", "could not parse jwt");
        return false;
    };
    let Some(jwk) = jwk.transform::<Jwk>() else {
        log_error!("VALIDATER", "failed to transform to jwk");
        return false;
    };

    let Some(verifier) = verifier_for_jwk(jwk) else {
        log_error!("VALIDATER", "could not parse jwk into key");
        return false;
    };
    // Perform full validation with signature check.
    jwt.payload_with_verifier(verifier.as_ref(), &KbJwtVerifier)
        .is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_jwk_parsing() {
        let jwk_str = r#"{"crv":"P-256","kty":"EC","x":"1fwnwoN8zatr6kD_bvwY2zQDV4D6blE7mzTliQF11Jc","y":"9-cDZlPqXVlJnE0rcUUyy7P_15x7RLE-jiNGqHA9FP4"}"#;
        match p256::PublicKey::from_jwk_str(jwk_str) {
            Ok(_) => {}
            Err(e) => {
                panic!("{e}");
            }
        }
    }
}
