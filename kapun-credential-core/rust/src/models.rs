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

use kapun_util_rust::value::{JsonNumber, Value};
use serde::{Deserialize, Serialize};
use std::{hash::Hash, sync::Arc};

use crate::claims_pointer::Selector;

pub type Pointer = Vec<PointerPart>;

/// A credential payload tagged with its format identifier.
///
/// The wallet and credential core treat the format identifier as opaque. Concrete formats may
/// define additional behavior in their own packages without adding variants to this shared model.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CredentialFormat {
    pub format_id: String,
    pub payload: String,
}

/// A stored or newly issued credential with an opaque format payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Credential {
    pub credential: CredentialFormat,
}

/// Wallet storage projection of a credential; its format remains opaque here.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct VerifiableCredential {
    pub id: i64,
    pub identity_id: i64,
    pub name: String,
    pub metadata: String,
    pub payload: String,
}

impl VerifiableCredential {
    pub fn get_type(&self) -> Option<String> {
        serde_json::from_str::<serde_json::Value>(&self.metadata)
            .ok()?
            .get("credentialType")?
            .as_str()
            .map(str::to_string)
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(untagged)]
pub enum PointerPart {
    String(String),
    Index(u64),
    Null(Option<bool>),
}

impl From<PointerPart> for Value {
    fn from(value: PointerPart) -> Self {
        match value {
            PointerPart::String(s) => Value::String(s.to_string()),
            PointerPart::Index(i) => Value::Number(JsonNumber::Integer(i as i64)),
            PointerPart::Null(_) => Value::Null,
        }
    }
}

impl From<&str> for PointerPart {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}
impl From<usize> for PointerPart {
    fn from(value: usize) -> Self {
        Self::Index(value as u64)
    }
}
impl<T> From<Option<T>> for PointerPart {
    fn from(_value: Option<T>) -> Self {
        Self::Null(None)
    }
}

#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SpecVersion {
    PotentialUc5, // Specification for LSP POTENTIAL Usecase 5 (QES) - final draft v2: Transaction data included verbatim in key-binding JWT
    Oid4VpDraft23, // OpenID for Verifiable Presentations - draft 23: Transaction data is hashed in key-binding JWT
}

pub const fn default_required() -> bool {
    true
}

#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum SigningError {
    FailedToSign,
    InvalidSecret,
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format!("{:?}", self))
    }
}

impl std::error::Error for SigningError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait SignatureCreator: Send + Sync {
    fn alg(&self) -> String;
    fn sign(&self, bytes: Vec<u8>) -> Result<Vec<u8>, SigningError>;
}

#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait ClaimGetter: Send + Sync {
    fn get(&self, pointer: Arc<dyn Selector>) -> Vec<Value>;
}
