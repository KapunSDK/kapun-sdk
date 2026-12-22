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

use crate::crypto::base64_url_encode;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use josekit::jws::alg::JosekitCryptoProvider;
use josekit::kapun_crypto_provider::{KapunCryptoProvider, Signer, Verifier};
use kapun_x509::{der_parser::oid, x509_parser};
use oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OidEntry, OidRegistry};
use p256::NistP256;
use p256::pkcs8::DecodePublicKey;

#[derive(uniffi::Record, Clone, Debug)]
pub struct X509Certificate {
    serial: String,
    subject: String,
    authority_key_identifier: Option<String>,
    pub public_key: X509PublicKey,
    algo_oid: String,
    san: Vec<SanType>,
    original_cert: Vec<u8>,
    issuer: String,
}
#[derive(uniffi::Enum, Clone, Debug)]
pub enum X509PublicKey {
    P256 { x: String, y: String },
    Other { data: Vec<u8> },
}
#[derive(uniffi::Enum, Clone, Debug)]
pub enum SanType {
    DNS(String),
    URI(String),
}

#[derive(uniffi::Record)]
pub struct CertificateData {
    subject: SubjectIdentifier,
    issuer: SubjectIdentifier,
    not_before: i64,
    not_after: i64,
}
#[derive(uniffi::Record)]
pub struct SubjectIdentifier {
    country: Option<String>,
    state: Option<String>,
    organization: Option<String>,
    locality: Option<String>,
    common_name: String,
}

#[uniffi::export]
pub fn create_cert(
    certificate_data: CertificateData,
    pubkey: Vec<u8>,
    signing_key: Vec<u8>,
) -> Option<Vec<u8>> {
    let v: Box<dyn Verifier> =
        <JosekitCryptoProvider as KapunCryptoProvider>::verifier(pubkey).ok()?;
    let s: Box<dyn Signer> =
        <JosekitCryptoProvider as KapunCryptoProvider>::signer(signing_key).ok()?;
    let mut issuer = "".to_string();
    issuer.push_str("CN=");
    issuer.push_str(&certificate_data.issuer.common_name);
    if let Some(o) = certificate_data.issuer.organization {
        issuer.push_str(",O=");
        issuer.push_str(&o);
    }
    let mut subject = "".to_string();
    subject.push_str("CN=");
    subject.push_str(&certificate_data.subject.common_name);
    if let Some(o) = certificate_data.subject.organization {
        subject.push_str(",O=");
        subject.push_str(&o);
    }

    let cert =
        kapun_x509::builder::new_cert(v.as_ref(), s.as_ref(), &subject, Some(&issuer), None, false);
    Some(cert)
}

#[uniffi::export]
pub fn extract_certs(buf: Vec<u8>) -> Vec<X509Certificate> {
    try_extract_certs(buf).expect("invalid DER certificate")
}

/// The input did not contain a complete sequence of DER certificates.
#[derive(Debug, uniffi::Error)]
pub enum X509ParseError {
    MalformedCertificate,
}

impl std::fmt::Display for X509ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed DER certificate")
    }
}

/// Parses one or more concatenated DER certificates, returning an error for
/// empty, malformed, truncated, or trailing data. As with [`extract_certs`],
/// each result retains the full input buffer in `original_cert`. Parsing does
/// not verify certificate signatures or trust.
#[uniffi::export]
pub fn try_extract_certs(buf: Vec<u8>) -> Result<Vec<X509Certificate>, X509ParseError> {
    let mut oid_registry = OidRegistry::default().with_x509();
    let entry = OidEntry::new("organizationIdentifier", "organizationIdentifier");
    oid_registry.insert(oid!(2.5.4.97), entry);
    let mut certificates = vec![];
    let mut remaining_buf = buf.as_slice();
    loop {
        let (rest, cert) = x509_parser::parse_x509_certificate(remaining_buf)
            .map_err(|_| X509ParseError::MalformedCertificate)?;
        remaining_buf = rest;
        let mut sans = vec![];
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for san in &san.value.general_names {
                match san {
                    x509_parser::prelude::GeneralName::DNSName(dns) => {
                        sans.push(SanType::DNS(dns.to_string()))
                    }
                    x509_parser::prelude::GeneralName::URI(uri) => {
                        sans.push(SanType::URI(uri.to_string()))
                    }
                    _ => continue,
                }
            }
        }
        let aki = if let Ok(Some(extension)) = cert.get_extension_unique(&oid!(2.5.29.35)) {
            Some(BASE64_URL_SAFE_NO_PAD.encode(extension.value))
        } else {
            None
        };
        certificates.push(X509Certificate {
            original_cert: buf.clone(),
            algo_oid: cert.public_key().algorithm.oid().to_string(),
            serial: cert.serial.to_str_radix(16),
            authority_key_identifier: aki,
            subject: cert
                .subject
                .to_string_with_registry(&oid_registry)
                .unwrap_or(cert.subject().to_string()),
            issuer: cert
                .issuer()
                .to_string_with_registry(&oid_registry)
                .unwrap_or(cert.issuer().to_string()),
            public_key: if *cert.public_key().algorithm.oid() == OID_KEY_TYPE_EC_PUBLIC_KEY {
                try_extract_p256_key(&cert)
            } else {
                X509PublicKey::Other {
                    data: cert.public_key().subject_public_key.data.to_vec(),
                }
            },
            san: sans,
        });
        if rest.is_empty() {
            break;
        }
    }
    Ok(certificates)
}
/// Extract a p256 key if it is p256 only. Otherwise return the der encoded data directly
fn try_extract_p256_key(cert: &x509_parser::certificate::X509Certificate) -> X509PublicKey {
    let Ok(pub_key) = p256::PublicKey::from_public_key_der(cert.public_key().raw) else {
        return X509PublicKey::Other {
            data: cert.public_key().subject_public_key.data.to_vec(),
        };
    };
    let Ok(key) = pub_key.to_jwk().to_encoded_point::<NistP256>() else {
        return X509PublicKey::Other {
            data: cert.public_key().subject_public_key.data.to_vec(),
        };
    };
    X509PublicKey::P256 {
        x: base64_url_encode(key.x().unwrap().to_vec()),
        y: base64_url_encode(key.y().unwrap().to_vec()),
    }
}

/// Check validity even for a standalone leaf or a directly pinned certificate.
#[uniffi::export]
fn certificate_is_current(cert: &X509Certificate) -> bool {
    x509_parser::parse_x509_certificate(&cert.original_cert)
        .is_ok_and(|(rest, parsed)| rest.is_empty() && parsed.validity().is_valid())
}

#[uniffi::export]
fn verify_self_signed(cert: X509Certificate) -> bool {
    kapun_x509::x509::is_self_signed_user_cert::<_, JosekitCryptoProvider>(cert.original_cert)
}

#[uniffi::export]
fn verify_chain(certs: Vec<X509Certificate>) -> bool {
    let chain = certs
        .into_iter()
        .map(|a| a.original_cert)
        .collect::<Vec<_>>();
    kapun_x509::x509::verify_chain::<JosekitCryptoProvider>(chain)
}
#[uniffi::export]
fn verify_chain_with_trust_anchors(
    certs: Vec<X509Certificate>,
    trust_anchors: Vec<X509Certificate>,
) -> bool {
    let chain = certs
        .into_iter()
        .map(|a| a.original_cert)
        .collect::<Vec<_>>();
    let trust_anchors = trust_anchors
        .into_iter()
        .map(|a| a.original_cert)
        .collect::<Vec<_>>();
    kapun_x509::x509::verify_chain_with_trust_anchor::<JosekitCryptoProvider>(chain, trust_anchors)
}

#[cfg(test)]
mod tests {
    use josekit::jws::alg::JosekitCryptoProvider;
    use kapun_x509::x509_parser;
    use kapun_x509::x509_parser::time::ASN1Time;

    use crate::{base64_decode, jwt::get_x509_from_jwt};

    use super::{X509ParseError, extract_certs, try_extract_certs};

    // Synthetic P-256 certificate generated for these tests; contains no private key.
    const TEST_LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIBVTCB/aADAgECAgECMAoGCCqGSM49BAMCMBIxEDAOBgNVBAMMB1Rlc3QgQ0Ew
HhcNMjYxMTEzMTU0NjAyWhcNMzYxMTEwMTU0NjAyWjAUMRIwEAYDVQQDDAlUZXN0
IExlYWYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR7wPnqSmKVIne8jrTWAiZ6
54yLHVqTjBwPOO8pdpzL0/B3ZcmGaE8XccugveYvsoRsAQlMk4YySmRXS6Wog0+Z
o0IwQDAdBgNVHQ4EFgQUKnXcgVSfa2HmyeFx+4J65X4+QwIwHwYDVR0jBBgwFoAU
GjhOCc2ZFEn7eon2zMgIu7oRhSAwCgYIKoZIzj0EAwIDRwAwRAIgCoP3SdM/9NpU
c1IvptPmkFxPwIsSEm6fYDByzv5TzvUCIHCqYJ8o5FBXn18nKf8HXZUCnNQ2eYn0
KOhPlxk+GJT2
-----END CERTIFICATE-----";

    fn test_certificate(pem: &str) -> Vec<u8> {
        x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .expect("valid test PEM")
            .1
            .contents
    }

    #[test]
    fn fallible_parser_rejects_malformed_or_incomplete_input() {
        let cert = test_certificate(TEST_LEAF);
        for input in [
            vec![],
            vec![0x30, 0x03, 0x02, 0x01, 0x00],
            cert[..cert.len() - 1].to_vec(),
            [cert.clone(), vec![0xff]].concat(),
            [cert.clone(), cert[..cert.len() - 1].to_vec()].concat(),
        ] {
            assert!(matches!(
                try_extract_certs(input),
                Err(X509ParseError::MalformedCertificate)
            ));
        }
    }

    #[test]
    #[should_panic(expected = "invalid DER certificate")]
    fn existing_parser_panics_on_malformed_input() {
        extract_certs(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    }

    #[test]
    fn fallible_parser_matches_existing_parser_on_valid_input() {
        let der = test_certificate(TEST_LEAF);
        for input in [der.clone(), [der.clone(), der.clone()].concat()] {
            let parsed = try_extract_certs(input.clone()).unwrap();
            let existing = extract_certs(input.clone());
            assert_eq!(parsed.len(), existing.len());
            for (new, old) in parsed.iter().zip(existing.iter()) {
                assert_eq!(new.original_cert, input);
                assert_eq!(new.original_cert, old.original_cert);
                assert_eq!(new.subject, old.subject);
                assert_eq!(new.issuer, old.issuer);
                assert_eq!(new.serial, old.serial);
                assert_eq!(new.algo_oid, old.algo_oid);
                assert_eq!(new.authority_key_identifier, old.authority_key_identifier);
                assert_eq!(
                    format!("{:?}", new.public_key),
                    format!("{:?}", old.public_key)
                );
                assert_eq!(format!("{:?}", new.san), format!("{:?}", old.san));
            }
        }
    }

    #[test]
    fn test_san() {
        let cert = "MIIB5TCCAYugAwIBAgIQGUdF0kBiQGDawp+0dBSS5jAKBggqhkjOPQQDAjAdMQ4wDAYDVQQDEwVBbmltbzELMAkGA1UEBhMCTkwwHhcNMjUwNDEyMTQyMzMwWhcNMjYwNTAyMTQyMzMwWjAhMRIwEAYDVQQDEwljcmVkbyBkY3MxCzAJBgNVBAYTAk5MMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFXVNA0laa+5P2nk5PJFov8xhBFNz5UOJBIVsyk0SKSfqTfKMB6R+cFDNijdmBYyuEaUgMguUc8hOVnnreW9thKOBqDCBpTAdBgNVHQ4EFgQUYR8vFQTlkjf1/NnKeZxvY0Zz3aAwDgYDVR0PAQH/BAQDAgeAMBUGA1UdJQEB/wQLMAkGByiBjF0FAQIwHwYDVR0jBBgwFoAUL98waNYv9QnxIHb5CFgxjvZUtUswIQYDVR0SBBowGIYWaHR0cHM6Ly9mdW5rZS5hbmltby5pZDAZBgNVHREEEjAQgg5mdW5rZS5hbmltby5pZDAKBggqhkjOPQQDAgNIADBFAiBBwdS/cFBs3awtfP9GFVkgSOITQdPBMLhsJByjg7l2LQIhAPQJWy7qQsfq2GrdpcGXHrDVK0w/XnPF2XAT6rTX8uCP";
        let result = base64_decode(cert).unwrap();
        let certs = extract_certs(result);
        println!("{:?}", certs);
    }
    #[test]
    fn test_x509_chain() {
        let jwt = "eyJhbGciOiJFUzI1NiIsIng1YyI6WyJNSUlCNVRDQ0FZdWdBd0lCQWdJUUdVZEYwa0JpUUdEYXdwKzBkQlNTNWpBS0JnZ3Foa2pPUFFRREFqQWRNUTR3REFZRFZRUURFd1ZCYm1sdGJ6RUxNQWtHQTFVRUJoTUNUa3d3SGhjTk1qVXdOREV5TVRReU16TXdXaGNOTWpZd05UQXlNVFF5TXpNd1dqQWhNUkl3RUFZRFZRUURFd2xqY21Wa2J5QmtZM014Q3pBSkJnTlZCQVlUQWs1TU1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRUZYVk5BMGxhYSs1UDJuazVQSkZvdjh4aEJGTno1VU9KQklWc3lrMFNLU2ZxVGZLTUI2UitjRkROaWpkbUJZeXVFYVVnTWd1VWM4aE9Wbm5yZVc5dGhLT0JxRENCcFRBZEJnTlZIUTRFRmdRVVlSOHZGUVRsa2pmMS9ObktlWnh2WTBaejNhQXdEZ1lEVlIwUEFRSC9CQVFEQWdlQU1CVUdBMVVkSlFFQi93UUxNQWtHQnlpQmpGMEZBUUl3SHdZRFZSMGpCQmd3Rm9BVUw5OHdhTll2OVFueElIYjVDRmd4anZaVXRVc3dJUVlEVlIwU0JCb3dHSVlXYUhSMGNITTZMeTltZFc1clpTNWhibWx0Ynk1cFpEQVpCZ05WSFJFRUVqQVFnZzVtZFc1clpTNWhibWx0Ynk1cFpEQUtCZ2dxaGtqT1BRUURBZ05JQURCRkFpQkJ3ZFMvY0ZCczNhd3RmUDlHRlZrZ1NPSVRRZFBCTUxoc0pCeWpnN2wyTFFJaEFQUUpXeTdxUXNmcTJHcmRwY0dYSHJEVkswdy9YblBGMlhBVDZyVFg4dUNQIiwiTUlJQnp6Q0NBWFdnQXdJQkFnSVFWd0FGb2xXUWltOTRnbXlDaWMzYkNUQUtCZ2dxaGtqT1BRUURBakFkTVE0d0RBWURWUVFERXdWQmJtbHRiekVMTUFrR0ExVUVCaE1DVGt3d0hoY05NalF3TlRBeU1UUXlNek13V2hjTk1qZ3dOVEF5TVRReU16TXdXakFkTVE0d0RBWURWUVFERXdWQmJtbHRiekVMTUFrR0ExVUVCaE1DVGt3d1dUQVRCZ2NxaGtqT1BRSUJCZ2dxaGtqT1BRTUJCd05DQUFRQy9ZeUJwY1JRWDhaWHBIZnJhMVROZFNiUzdxemdIWUhKM21zYklyOFRKTFBOWkk4VWw4ekpsRmRRVklWbHM1KzVDbENiTitKOUZVdmhQR3M0QXpBK280R1dNSUdUTUIwR0ExVWREZ1FXQkJRdjN6Qm8xaS8xQ2ZFZ2R2a0lXREdPOWxTMVN6QU9CZ05WSFE4QkFmOEVCQU1DQVFZd0lRWURWUjBTQkJvd0dJWVdhSFIwY0hNNkx5OW1kVzVyWlM1aGJtbHRieTVwWkRBU0JnTlZIUk1CQWY4RUNEQUdBUUgvQWdFQU1Dc0dBMVVkSHdRa01DSXdJS0Flb0J5R0dtaDBkSEJ6T2k4dlpuVnVhMlV1WVc1cGJXOHVhV1F2WTNKc01Bb0dDQ3FHU000OUJBTUNBMGdBTUVVQ0lRQ1RnODBBbXFWSEpMYVp0MnV1aEF0UHFLSVhhZlAyZ2h0ZDlPQ21kRDUxWndJZ0t2VmtyZ1RZbHhTUkFibUtZNk1sa0g4bU0zU05jbkVKazlmR1Z3SkcrKzA9Il0sInR5cCI6Im9hdXRoLWF1dGh6LXJlcStqd3QifQ.eyJyZXNwb25zZV90eXBlIjoidnBfdG9rZW4iLCJjbGllbnRfaWQiOiJ4NTA5X3Nhbl9kbnM6ZnVua2UuYW5pbW8uaWQiLCJyZXNwb25zZV91cmkiOiJodHRwczovL2Z1bmtlLmFuaW1vLmlkL29pZDR2cC8wMTkzNjkwMS0yMzkwLTcyMmUtYjlmMS1iZjQyZGI0ZGI3Y2EvYXV0aG9yaXplP3Nlc3Npb249MDAyZGMwNzQtZDhhYi00MmQ4LWJmNWMtOTg3NWRhYTVjNzZkIiwicmVzcG9uc2VfbW9kZSI6ImRpcmVjdF9wb3N0Lmp3dCIsIm5vbmNlIjoiNzAzNTAxNjY1OTM0NzMwMDQ5NzQyMTAwIiwiZGNxbF9xdWVyeSI6eyJjcmVkZW50aWFscyI6W3siaWQiOiIwIiwiZm9ybWF0IjoiZGMrc2Qtand0IiwibWV0YSI6eyJ2Y3RfdmFsdWVzIjpbImV1LmV1cm9wYS5lYy5ldWRpLmhpaWQuMSJdfSwiY2xhaW1zIjpbeyJwYXRoIjpbImhlYWx0aF9pbnN1cmFuY2VfaWQiXSwiaWQiOiJoZWFsdGhfaW5zdXJhbmNlX2lkIn0seyJwYXRoIjpbImFmZmlsaWF0aW9uX2NvdW50cnkiXSwiaWQiOiJhZmZpbGlhdGlvbl9jb3VudHJ5In1dfV0sImNyZWRlbnRpYWxfc2V0cyI6W3sib3B0aW9ucyI6W1siMCJdXSwicHVycG9zZSI6IlRvIHJlY2VpdmUgeW91ciBwcmVzY3JpcHRpb24gYW5kIGZpbmFsaXplIHRoZSB0cmFuc2FjdGlvbiwgd2UgcmVxdWlyZSB0aGUgZm9sbG93aW5nIGF0dHJpYnV0ZXMifV19LCJjbGllbnRfbWV0YWRhdGEiOnsiandrcyI6eyJrZXlzIjpbeyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6InAwdDhKVmsxanctR3lsUjc3emNxUUp2Q05lODB2TERfUC1CYUZueklndmsiLCJ5IjoiMmV5eF9QcUFTTlFVaEhhQUZQRUdfei0wRE1yTlM5WWVXb0VQNFZva21PdyIsImtpZCI6InpEbmFlYmgxdGRWblBpa1BMaXg5TDRtTWh4Tll3aENNc3ZtR0x0OWk0TmlCcHFncW4iLCJ1c2UiOiJlbmMifV19LCJ2cF9mb3JtYXRzIjp7Im1zb19tZG9jIjp7ImFsZyI6WyJFZERTQSIsIkVTMjU2IiwiRVMzODQiXX0sImp3dF92YyI6eyJhbGciOlsiRWREU0EiLCJFUzI1NiIsIkVTMzg0IiwiRVMyNTZLIl19LCJqd3RfdmNfanNvbiI6eyJhbGciOlsiRWREU0EiLCJFUzI1NiIsIkVTMzg0IiwiRVMyNTZLIl19LCJqd3RfdnBfanNvbiI6eyJhbGciOlsiRWREU0EiLCJFUzI1NiIsIkVTMzg0IiwiRVMyNTZLIl19LCJqd3RfdnAiOnsiYWxnIjpbIkVkRFNBIiwiRVMyNTYiLCJFUzM4NCIsIkVTMjU2SyJdfSwibGRwX3ZjIjp7InByb29mX3R5cGUiOlsiRWQyNTUxOVNpZ25hdHVyZTIwMjAiXX0sImxkcF92cCI6eyJwcm9vZl90eXBlIjpbIkVkMjU1MTlTaWduYXR1cmUyMDIwIl19LCJ2YytzZC1qd3QiOnsia2Itand0X2FsZ192YWx1ZXMiOlsiRWREU0EiLCJFUzI1NiIsIkVTMzg0IiwiRVMyNTZLIl0sInNkLWp3dF9hbGdfdmFsdWVzIjpbIkVkRFNBIiwiRVMyNTYiLCJFUzM4NCIsIkVTMjU2SyJdfSwiZGMrc2Qtand0Ijp7ImtiLWp3dF9hbGdfdmFsdWVzIjpbIkVkRFNBIiwiRVMyNTYiLCJFUzM4NCIsIkVTMjU2SyJdLCJzZC1qd3RfYWxnX3ZhbHVlcyI6WyJFZERTQSIsIkVTMjU2IiwiRVMzODQiLCJFUzI1NksiXX19LCJhdXRob3JpemF0aW9uX2VuY3J5cHRlZF9yZXNwb25zZV9hbGciOiJFQ0RILUVTIiwiYXV0aG9yaXphdGlvbl9lbmNyeXB0ZWRfcmVzcG9uc2VfZW5jIjoiQTEyOEdDTSIsImxvZ29fdXJpIjoiaHR0cHM6Ly9mdW5rZS5hbmltby5pZC9hc3NldHMvdmVyaWZpZXJzL3JlZGNhcmUucG5nIiwiY2xpZW50X25hbWUiOiJSZWRjYXJlIFBoYXJtYWN5IiwicmVzcG9uc2VfdHlwZXNfc3VwcG9ydGVkIjpbInZwX3Rva2VuIl19LCJzdGF0ZSI6IjU4NDY0NDg5OTA4NTk1NDkwMzA5MzQ1NSIsImF1ZCI6Imh0dHBzOi8vZnVua2UuYW5pbW8uaWQvb2lkNHZwLzAxOTM2OTAxLTIzOTAtNzIyZS1iOWYxLWJmNDJkYjRkYjdjYS9hdXRob3JpemF0aW9uLXJlcXVlc3RzLzAwMmRjMDc0LWQ4YWItNDJkOC1iZjVjLTk4NzVkYWE1Yzc2ZCIsImV4cCI6MTc0NjUyNTI2MywiaWF0IjoxNzQ2NTI0OTYzfQ.zGuAMwA8eOaRx83lpD8OuWEDyOrXSaqWFpH5iwZKQ9l7As6XLYfWOAuTUeSa38RppjNxlRNM2VL7eN7t8KiHFQ";
        let certs = get_x509_from_jwt(jwt.to_string()).unwrap();
        let chain = certs
            .into_iter()
            .map(|a| a.original_cert)
            .collect::<Vec<_>>();
        assert!(kapun_x509::x509::verify_chain_at::<JosekitCryptoProvider>(
            chain,
            ASN1Time::from_timestamp(1746524963).unwrap(),
            true,
            true,
        ));
    }
    #[test]
    fn test_x509_with_aki() {
        let aki = "-----BEGIN CERTIFICATE-----
MIIEWjCCA0KgAwIBAgIQC/2k+ogVBpMJ409phBMnDzANBgkqhkiG9w0BAQsFADA7
MQswCQYDVQQGEwJVUzEeMBwGA1UEChMVR29vZ2xlIFRydXN0IFNlcnZpY2VzMQww
CgYDVQQDEwNXUjIwHhcNMjYwMTI2MDg0MjAxWhcNMjYwNDIwMDg0MjAwWjAWMRQw
EgYDVQQDDAsqLmdvb2dsZS5jaDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHQx
wYSi27+sZRyI/AGI0L1Z6CvizfNfnarZoVI4QAT8YduwMgoQ/33WkW7ItekFtCJF
eU1dIx15o03FAhIw2LijggJIMIICRDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAww
CgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQU9/mNOJXx8ARmzVOn
ZuJjFzvW0A8wHwYDVR0jBBgwFoAU3hse7XkV1D43JMMhu+w0OW1CsjAwWAYIKwYB
BQUHAQEETDBKMCEGCCsGAQUFBzABhhVodHRwOi8vby5wa2kuZ29vZy93cjIwJQYI
KwYBBQUHMAKGGWh0dHA6Ly9pLnBraS5nb29nL3dyMi5jcnQwIQYDVR0RBBowGIIL
Ki5nb29nbGUuY2iCCWdvb2dsZS5jaDATBgNVHSAEDDAKMAgGBmeBDAECATA2BgNV
HR8ELzAtMCugKaAnhiVodHRwOi8vYy5wa2kuZ29vZy93cjIvb0JGWVlhaHpnVkku
Y3JsMIIBAwYKKwYBBAHWeQIEAgSB9ASB8QDvAHUA0W6ppWgHfmY1oD83pd28A6U8
QRIU1IgY9ekxsyPLlQQAAAGb+a6DVQAABAMARjBEAiBEySufKvVNB3o8zjnF4WDa
FOpB2KEGq7Gc0ky8UgFZWAIgVtZfbHKQDSR8+S1a979PpSt3s8WogGxi+5DFtyD+
bX0AdgAOV5S8866pPjMbLJkHs/eQ35vCPXEyJd0hqSWsYcVOIQAAAZv5roJ+AAAE
AwBHMEUCIQDSXZ6+nIrq2tOlc6nxZmnwo3k1J4xlk9s3VGa4gk42ugIgSEoQ831i
nvNinxJCCn4EUNBAEQZZ83mn47F4TJoWc94wDQYJKoZIhvcNAQELBQADggEBAETx
h2jqQoFB7fz9mGyHxbmbSfPwAjO3J8zSrqVWQXfAgyTlaL38XlQpmv/r5gQ7btGN
wx5e4a3tj2QmP7PiWlSavedf01J9NsOyL9QEYEEFLYhrPp25NPXKh5XFUvbPIwVA
8PM5mperE+9XYVlRfLmv9iGME1GnFgSYjB1jQcXXbe/+nHY3M5UPSDWgVYH8vAVI
b5MVq6xm0SL7cGvK7HG9Vp9fcROjozkeoB1zIoB3j2Nrjw5rGhPZTBgnJVnc72s9
Gne7v8ihgDj51jzj6AhXdVUwrQ4vOVAWWwZCZxvpJ+VAUVXcTxXj3g+DNuHZcJOy
nnW2WuEYWxYBKIHcotA=
-----END CERTIFICATE-----";
        let (_, cert) = x509_parser::pem::parse_x509_pem(aki.as_bytes()).unwrap();
        let certs = extract_certs(cert.contents);
        println!("{:?}", certs);
    }
}
