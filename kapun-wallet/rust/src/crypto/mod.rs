/* Copyright 2024 Ubique Innovation AG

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

//! Exposing some utilities for encoding/decoding, signing and hashing.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use sha2::Digest;

pub mod encryption;
pub mod signing;

/// Base64 url encode bytes using no padding
pub fn b64url_encode_bytes<R: AsRef<[u8]>>(bytes: R) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes.as_ref())
}

/// Base64 URL decode bytes using no padding
pub fn b64url_decode_bytes<R: AsRef<[u8]>>(value: R) -> Result<Vec<u8>, base64::DecodeError> {
    BASE64_URL_SAFE_NO_PAD.decode(value.as_ref())
}

/// Sha256 digest helper function
pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);

    hasher.finalize().to_vec()
}
