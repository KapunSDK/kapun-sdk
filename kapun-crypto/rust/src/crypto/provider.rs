/* Copyright 2026 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied. See the License for the
specific language governing permissions and limitations
under the License.
 */

use josekit::jws::alg::JosekitCryptoProvider;
use josekit::kapun_crypto_provider::{
    KapunCryptoProvider, Signer as ProviderSigner, Verifier as ProviderVerifier,
};

use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum VerifierError {
    InvalidKey,
    InvalidSignature,
}

impl std::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid verification key",
            Self::InvalidSignature => "invalid signature",
        })
    }
}

impl std::error::Error for VerifierError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum SignerError {
    InvalidKey,
    SigningFailed,
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid signing key",
            Self::SigningFailed => "signing failed",
        })
    }
}

impl std::error::Error for SignerError {}

/// A binary signature verifier backed by Josekit.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Verifier {
    inner: Box<dyn ProviderVerifier>,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Verifier {
    /// Create a verifier from a public JWK.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn from_jwk(jwk: String) -> Result<Arc<Self>, VerifierError> {
        Self::from_key_data(jwk.into_bytes())
    }

    /// Create a verifier from a DER-encoded public key.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn from_der(public_key: Vec<u8>) -> Result<Arc<Self>, VerifierError> {
        Self::from_key_data(public_key)
    }

    /// Verify a signature over arbitrary binary data.
    pub fn verify(&self, message: Vec<u8>, signature: Vec<u8>) -> Result<(), VerifierError> {
        self.inner
            .kapun_verify(message, signature)
            .map_err(|_| VerifierError::InvalidSignature)
    }
}

impl Verifier {
    fn from_key_data(key_data: Vec<u8>) -> Result<Arc<Self>, VerifierError> {
        let inner = <JosekitCryptoProvider as KapunCryptoProvider>::verifier(key_data)
            .map_err(|_| VerifierError::InvalidKey)?;
        Ok(Arc::new(Self { inner }))
    }
}

/// A binary signer backed by Josekit.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Signer {
    inner: Box<dyn ProviderSigner>,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Signer {
    /// Create a signer from a private JWK.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn from_jwk(jwk: String) -> Result<Arc<Self>, SignerError> {
        Self::from_key_data(jwk.into_bytes())
    }

    /// Create a signer from a DER-encoded private key.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn from_der(private_key: Vec<u8>) -> Result<Arc<Self>, SignerError> {
        Self::from_key_data(private_key)
    }

    /// Sign arbitrary binary data.
    pub fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
        self.inner
            .kapun_sign(message)
            .map_err(|_| SignerError::SigningFailed)
    }
}

impl Signer {
    fn from_key_data(key_data: Vec<u8>) -> Result<Arc<Self>, SignerError> {
        let inner = <JosekitCryptoProvider as KapunCryptoProvider>::signer(key_data)
            .map_err(|_| SignerError::InvalidKey)?;
        Ok(Arc::new(Self { inner }))
    }
}

#[cfg(test)]
mod tests {
    use super::{Signer, Verifier, VerifierError};
    use josekit::jwk::KeyPair;
    use josekit::jws::alg::ecdsa::EcdsaJwsAlgorithm::Es256;

    #[test]
    fn signs_and_verifies_binary_data_from_jwks() {
        let key_pair = Es256.generate_key_pair().unwrap();
        let public_jwk = key_pair.to_jwk_public_key().to_string();
        let private_jwk = key_pair.to_jwk_private_key().to_string();

        let signer = Signer::from_jwk(private_jwk).unwrap();
        let verifier = Verifier::from_jwk(public_jwk).unwrap();
        let message = vec![0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff];

        let signature = signer.sign(message.clone()).unwrap();
        verifier.verify(message.clone(), signature.clone()).unwrap();

        let mut tampered_message = message;
        tampered_message[0] ^= 0x01;
        assert_eq!(
            verifier.verify(tampered_message, signature),
            Err(VerifierError::InvalidSignature)
        );
    }

    #[test]
    fn signs_and_verifies_with_der_keys() {
        let key_pair = Es256.generate_key_pair().unwrap();
        let public_key = key_pair.to_der_public_key();
        let private_key = key_pair.to_der_private_key();

        let signer = Signer::from_der(private_key).unwrap();
        let verifier = Verifier::from_der(public_key).unwrap();
        let message = b"test".to_vec();

        let signature = signer.sign(message.clone()).unwrap();
        verifier.verify(message, signature).unwrap();
    }
}
