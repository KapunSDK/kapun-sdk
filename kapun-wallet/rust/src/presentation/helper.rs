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
//! Provide some helper functions in the presentation/proof process.

use std::str::FromStr;

use anyhow::anyhow;
use regex::Regex;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ApiError;
#[cfg(feature = "reqwest")]
use crate::agents::{AgentInfo, AgentType};
#[cfg(all(feature = "reqwest", feature = "oid4vp"))]
use crate::get_reqwest_client;
use kapun_crypto_rust::jwx::EncryptionParameters;
use kapun_util_rust::log_warn;

/// Wrap AuthorizationRequest and AgentInfo into one struct
pub(crate) struct ARWrapper(pub kapun_util_rust::value::Value, pub AgentInfo, pub String);

impl From<(kapun_util_rust::value::Value, AgentInfo, String)> for ARWrapper {
    fn from(value: (kapun_util_rust::value::Value, AgentInfo, String)) -> Self {
        ARWrapper(value.0, value.1, value.2)
    }
}

impl ARWrapper {
    /// Try fetching AuthorizationRequest and AgentInfo from a data blob.
    /// Usually the data blob is encoded in a QR-Code and contains an url-scheme known
    /// to the Wallet.
    /// We also provide some fallback mechanisms to account for earlier (slightly) wrong versions.
    pub async fn from_url_async(url: Url) -> Result<Self, ApiError> {
        log_warn!("RDDEBUG", "from_url_async");
        let Ok(client) = get_reqwest_client().build() else {
            return Err(anyhow::anyhow!("client failed to build").into());
        };
        let scheme = url.scheme();
        if ![
            "https",
            "http",
            "openid4vp",
            "haip",
            "mdoc-openid4vp",
            "eudi-openid4vp",
            "swiyu",
        ]
        .contains(&scheme)
        {
            return Err(anyhow!("invalid scheme").into());
        }
        let mut params: Value =
            serde_urlencoded::from_str(url.query().unwrap_or("")).unwrap_or_default();
        if let Some(params) = params.as_object_mut() {
            for value in params.values_mut() {
                if let Value::String(encoded_json) = value {
                    if let Ok(decoded_json) = serde_json::from_str(encoded_json) {
                        *value = decoded_json;
                    }
                }
            }
        }
        if let Some(redirect_uri) = params.get("redirect_uri").and_then(|a| a.as_str()) {
            let data = PresentationData {
                redirect_uri: redirect_uri.to_string(),
            };
            log_warn!("RDDEBUG", "from_url_async try fetch");
            return Ok(data.fetch_authorization_request(&client).await?.into());
        }
        if let Some(redirect_uri) = params.get("request_uri").and_then(|a| a.as_str()) {
            let data = PresentationData {
                redirect_uri: redirect_uri.to_string(),
            };
            return Ok(data.fetch_authorization_request(&client).await?.into());
        }
        log_warn!("RDDEBUG", "from_url_async parsing OpenID4VP request");
        let metadata = if let Some(client_metadata_uri) =
            params.get("client_metadata_uri").and_then(|a| a.as_str())
        {
            let r: Value = client
                .get(client_metadata_uri)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            Some(r)
        } else {
            params.get("client_metadata").cloned()
        };
        let client_id = params
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or(anyhow!("client_id missing"))?
            .to_string();
        if let (Some(params), Some(metadata)) = (params.as_object_mut(), metadata.as_ref()) {
            params.insert("client_metadata".to_string(), metadata.clone());
        }
        let name = metadata
            .as_ref()
            .and_then(|a| a.get("client_name"))
            .and_then(|a| a.as_str())
            .map(|a| a.to_string())
            .unwrap_or(String::from(
                client_id.as_str(),
            ));
        let response_uri = params
            .get("response_uri")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let v: kapun_util_rust::value::Value = params.into();
        Ok(ARWrapper(
            v.clone(),
            AgentInfo {
                r#type: AgentType::Verifier {
                    trust_chain: vec![],
                },
                name,
                domain: client_id.clone(),
                trust_anchor: "".to_string(),
                valid: client_id == response_uri,
                trusted: false,
            },
            url.to_string(),
        ))
    }
}

/// Data struct defining what information is needed for the wallet
/// to start a presentation.
#[derive(Debug, Deserialize)]
pub(super) struct PresentationData {
    pub(super) redirect_uri: String,
}

impl FromStr for PresentationData {
    type Err = anyhow::Error;

    fn from_str(blob: &str) -> Result<Self, Self::Err> {
        serde_json::from_str(blob).map_err(|e| e.into())
    }
}

impl PresentationData {
    /// Using the URI fetch the authorization_request, parse and validate it!
    pub(super) async fn fetch_authorization_request(
        &self,
        client: &reqwest::Client,
    ) -> Result<(kapun_util_rust::value::Value, AgentInfo, String), ApiError> {
        let jwt_response = client.get(&self.redirect_uri).send().await?;

        if !jwt_response.status().is_success() {
            let headers = jwt_response.headers().clone();
            let status = jwt_response.status().as_u16();

            let jwt: Option<String> = jwt_response.text().await.ok();
            return Err((status, jwt, headers).into());
        }
        let Ok(jwt) = jwt_response.text().await else {
            return Err(anyhow!("Could not read response body").into());
        };
        println!("{jwt}");

        AgentInfo::from_auth_request(jwt)
            .await
            .map_err(|e| anyhow!(e).into())
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn encrypt_vp_token_response(
    vp_token: kapun_util_rust::value::Value,
    mdoc_generated_nonce: String,
    nonce: Vec<u8>,
    state: Option<String>,
    metadata: kapun_util_rust::value::Value,
) -> Result<String, ApiError> {
    log_warn!("OID4VP", "Encrypting vp_token response");
    let encrypter = EncryptionParameters::try_from(&metadata).map_err(|error| anyhow!(error))?;
    let object = if let Some(state) = state {
        json!({
            "vp_token": vp_token,
            "state" : state
        })
    } else {
        json!({
            "vp_token": vp_token
        })
    }
    .as_object()
    .ok_or_else(|| anyhow!("Should not happen"))?
    .to_owned();
    let response = encrypter
        .encrypt(
            object,
            Some(mdoc_generated_nonce.as_bytes().to_vec()),
            Some(nonce),
            None,
        )
        .map_err(|error| anyhow!(error))?;
    Ok(response)
}

/// Use a originally jsonpath disclosure_path and transform it to a normalized version.
pub fn transform_disclosure_path(path: &str) -> String {
    thread_local! {
        // We know the regex works!
        static ARRAY_INDICES : Regex =  #[allow(clippy::unwrap_used, clippy::expect_used)] { Regex::new(r"\[(\d+)\]").unwrap() };
        static PROPERTY_ACCESSOR : Regex = #[allow(clippy::unwrap_used, clippy::expect_used)] { Regex::new(r"\[('.+?')\]").unwrap() };
    };

    ARRAY_INDICES.with(move |a| {
        PROPERTY_ACCESSOR.with(move |b| {
            let p = a.replace_all(path, "/$1");
            let p = b.replace_all(&p, "/$1");

            let p = p
                .replace('$', "")
                .replace('.', "/")
                .replace("[", "")
                .replace("]", "")
                .replace("'", "");
            p.to_string()
        })
    })
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
/// get disclosure path to allow for better localization handling
pub fn get_disclosure_path(path: String) -> String {
    let path = path.replace("$['eu.europa.ec.eudi.pid.1']", "");
    transform_disclosure_path(&path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::VecDeque;

    use base64::Engine;
    use heidi_jwt::jwt::creator::JwtCreator;
    use heidi_jwt::{ES256, JwsAlgorithm, JwsHeader};
    use serde_json::json;

    use super::transform_disclosure_path;

    /// Create test credentials using a test-only issuer key.
    #[allow(dead_code)]
    fn sign_with_test_issuer_key(kb_public_key: Vec<u8>, json: String) -> String {
        use p256::pkcs8::EncodePrivateKey;

        let secret_key = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let signer = ES256
            .signer_from_der(secret_key.to_pkcs8_der().unwrap().as_bytes())
            .unwrap();

        let payload = {
            let mut payload: serde_json::Value =
                serde_json::from_str(&json).expect("json decoding failed");
            let holder_public_key = p256::PublicKey::from_sec1_bytes(&kb_public_key)
                .expect("public_key decoding failed");
            let holder_jwk = holder_public_key.to_jwk();

            payload["cnf"] = json!({
                "jwk": serde_json::to_value(&holder_jwk).unwrap()
            });
            payload["cnf"]["jwk"]["alg"] = serde_json::Value::String("ES256".into());
            payload
        };
        let mut header = JwsHeader::new();
        header.set_algorithm(ES256.name());
        header.set_token_type("vc+sd-jwt");

        payload
            .create_jwt(
                &header,
                Some("example-test"),
                heidi_jwt::chrono::Duration::weeks(52),
                &Box::new(signer),
            )
            .expect("JWT creation failed")
    }

    #[test]
    fn test_transform() {
        let path = "$['age_equal_or_over']['16']";
        let p = transform_disclosure_path(path);
        assert_eq!("/age_equal_or_over/16", p.as_str());

        let path = "$['place_of_birth']['locality']";
        let p = transform_disclosure_path(path);
        assert_eq!("/place_of_birth/locality", p.as_str());

        let path = "$['age_in_years']";
        let p = transform_disclosure_path(path);
        assert_eq!("/age_in_years", p.as_str());
    }

    #[test]
    fn test_chain_validation() {
        let mut data = ["MIIBZzCCAQ2gAwIBAgIGAZEso3O5MAoGCCqGSM49BAMCMB8xHTAbBgNVBAMMFGh0dHBzOi8vYXV0aG9yaXR5LmNoMB4XDTI0MDgwNzExMzk1NVoXDTI1MDgwNzExMzk1NVowITEfMB0GA1UEAwwWc2NobmFwc2xhZGVuLnViaXF1ZS5kZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKuPN6rBD/y2nMS6JECcIxXj+O/M+/RS0Cs+CJ2u1F5wbrI5t4BdlFDueRdMDytcUcTgXZJnxX8gmzcQ+xoMbXCjMzAxMCEGA1UdEQQaMBiCFnNjaG5hcHNsYWRlbi51YmlxdWUuZGUwDAYDVR0TAQH/BAIwADAKBggqhkjOPQQDAgNIADBFAiAlGalROicGPBCjeHQE7z+iNLCdzJu55qznLMV3t//21QIhAPkoattZLCoUy28gf9IvbIVNZiB49a88y7XrrMRwR3c0","MIIBZTCCAQygAwIBAgIGAZEso3OBMAoGCCqGSM49BAMCMB8xHTAbBgNVBAMMFGh0dHBzOi8vYXV0aG9yaXR5LmNoMB4XDTI0MDgwNzExMzk1NVoXDTI1MDgwNzExMzk1NVowHzEdMBsGA1UEAwwUaHR0cHM6Ly9hdXRob3JpdHkuY2gwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAScIjAmHrkp3TC6bisgaqmszbKkpY0iGTdHF2rcRemJCV+ikotDt7G+ApwG0m6fxt8aBJHeJ2mssLvZBmZj5LtWozQwMjAfBgNVHREEGDAWghRodHRwczovL2F1dGhvcml0eS5jaDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIBwVkphb/oKV1raVo+gHmnxnAasvbX4IlDpp2dO9ROxOAiBwmoYDC4L/zjO/+Tt2YqrE2fK3bUyMvnTyI+Reia9IgA=="].iter().map(|a| base64::prelude::BASE64_STANDARD.decode(a).unwrap()).collect::<VecDeque<_>>();

        let leaf_certificate = data.pop_front().unwrap();
        let (_, parsed_cert) =
            x509_parser::parse_x509_certificate(&leaf_certificate).expect("Could not parse x509");
        println!("{:?}", parsed_cert.subject_alternative_name());

        let _jwt = "eyJ4NWMiOlsiTUlJQlp6Q0NBUTJnQXdJQkFnSUdBWkVzdmt6Wk1Bb0dDQ3FHU000OUJBTUNNQjh4SFRBYkJnTlZCQU1NRkdoMGRIQnpPaTh2WVhWMGFHOXlhWFI1TG1Ob01CNFhEVEkwTURnd056RXlNRGt4TkZvWERUSTFNRGd3TnpFeU1Ea3hORm93SVRFZk1CMEdBMVVFQXd3V2MyTm9ibUZ3YzJ4aFpHVnVMblZpYVhGMVpTNWtaVEJaTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEEwSUFCS3VQTjZyQkQveTJuTVM2SkVDY0l4WGorTy9NKy9SUzBDcytDSjJ1MUY1d2JySTV0NEJkbEZEdWVSZE1EeXRjVWNUZ1haSm54WDhnbXpjUSt4b01iWENqTXpBeE1DRUdBMVVkRVFRYU1CaUNGbk5qYUc1aGNITnNZV1JsYmk1MVltbHhkV1V1WkdVd0RBWURWUjBUQVFIL0JBSXdBREFLQmdncWhrak9QUVFEQWdOSUFEQkZBaUJIK3lDYTlTaGVtc0xQU1ladFEzWVpoUWVPZWNyWTBHRGFtNzhPclJoMVdBSWhBS1JER3A1Yjc1enF2b0p1VWRWVFBWVEI2VGI2QWZ4SkVYY2FZcTk3UHFnbSIsIk1JSUJaakNDQVF5Z0F3SUJBZ0lHQVpFc3Zrek9NQW9HQ0NxR1NNNDlCQU1DTUI4eEhUQWJCZ05WQkFNTUZHaDBkSEJ6T2k4dllYVjBhRzl5YVhSNUxtTm9NQjRYRFRJME1EZ3dOekV5TURreE5Gb1hEVEkxTURnd056RXlNRGt4TkZvd0h6RWRNQnNHQTFVRUF3d1VhSFIwY0hNNkx5OWhkWFJvYjNKcGRIa3VZMmd3V1RBVEJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVNjSWpBbUhya3AzVEM2YmlzZ2FxbXN6YktrcFkwaUdUZEhGMnJjUmVtSkNWK2lrb3REdDdHK0Fwd0cwbTZmeHQ4YUJKSGVKMm1zc0x2WkJtWmo1THRXb3pRd01qQWZCZ05WSFJFRUdEQVdnaFJvZEhSd2N6b3ZMMkYxZEdodmNtbDBlUzVqYURBUEJnTlZIUk1CQWY4RUJUQURBUUgvTUFvR0NDcUdTTTQ5QkFNQ0EwZ0FNRVVDSVFDS3lDckVkT1dYeXFKT1lXQWtIcFdNZWRWRXRTTVVPSUhveEhoZmNBeWxxQUlnVFJtcGJmaEJXOGJ6UGFyR2E2NGhQUG4zMGNvK3plaFdqQUFNWGlIRjNDND0iXSwiYWxnIjoiRVMyNTYifQ.eyJyZXNwb25zZV91cmkiOiJvaWQ0dnAtdmVyaWZpZXItd3MtZGV2LnViaXF1ZS5jaC92MS93YWxsZXQvYXV0aG9yaXphdGlvbiIsImF1ZCI6Imh0dHBzOi8vc2VsZi1pc3N1ZWQubWUvdjIiLCJjbGllbnRfaWRfc2NoZW1lIjoieDUwOV9zYW5fZG5zIiwicmVzcG9uc2VfdHlwZSI6InZwX3Rva2VuIiwicHJlc2VudGF0aW9uX2RlZmluaXRpb24iOnsiaWQiOiJhMjJhN2ZjYy1mZTM3LTQ5ZTItOTU4My1lMmM2MGYxNjI3NzQiLCJpbnB1dF9kZXNjcmlwdG9ycyI6W3siaWQiOiJzb21lIGNyZWRlbnRpYWwiLCJuYW1lIjoic2FtcGxlIGlucHV0IGRlc2NyaXB0b3IiLCJwdXJwb3NlIjoiQVBJIHRlc3RzIiwiZm9ybWF0Ijp7InZjK3NkLWp3dCI6e319LCJncm91cCI6WyJBIl0sImNvbnN0cmFpbnRzIjp7ImZpZWxkcyI6W3sicGF0aCI6WyIkLmdpdmVuX25hbWUiXSwicHVycG9zZSI6IkFQSSB0ZXN0cyIsIm5hbWUiOiJzYW1wbGUgaW5wdXQgZGVzY3JpcHRvciBmaWVsZCIsImludGVudF90b19yZXRhaW4iOmZhbHNlLCJvcHRpb25hbCI6ZmFsc2V9XSwibGltaXRfZGlzY2xvc3VyZSI6InJlcXVpcmVkIn19XSwibmFtZSI6IlNhbXBsZSBjcmVkZW50aWFsIHJlcXVlc3QiLCJwdXJwb3NlIjoiQVBJIHRlc3RzIiwic3VibWlzc2lvbl9yZXF1aXJlbWVudHMiOlt7Im5hbWUiOiJzYW1wbGUgc3VibWlzc2lvbiByZXF1aXJlbWVudCIsInB1cnBvc2UiOiJBUEkgdGVzdHMiLCJydWxlIjoiUElDSyIsImNvdW50IjoxLCJmcm9tIjoiQSJ9XX0sInN0YXRlIjoiNjFkMjBiZGMtYjc5Yi00ZDVjLWIzOWMtNjAzY2RiMWVmYjI4Iiwibm9uY2UiOiJ0ZXN0cy1ub25jZSIsImNsaWVudF9pZCI6InNjaG5hcHNsYWRlbi51YmlxdWUuZGUiLCJjbGllbnRfbWV0YWRhdGEiOnsidnBfZm9ybWF0cyI6eyJtc29fbWRvYyI6eyJhbGciOlsiRVMyNTYiLCJFUzM4NCIsIkVTNTEyIiwiRWREU0EiXX0sInZjK3NkLWp3dCI6eyJzZC1qd3RfYWxnX3ZhbHVlcyI6WyJFUzI1NiIsIkVTMzg0IiwiRVM1MTIiLCJFZERTQSJdLCJrYi1qd3RfYWxnX3ZhbHVlcyI6WyJFUzI1NiIsIkVTMzg0IiwiRVM1MTIiLCJFZERTQSJdfX19LCJyZXNwb25zZV9tb2RlIjoiZGlyZWN0X3Bvc3QifQ.PKXofatUruhhaGoeGbpLUZce-7WpQYusEaoNYDoe9964GgVLaOEQ9s09zsR3HJLUiKQ-32HOSoVFELCovs_SqA";

        // let header = jsonwebtoken::decode_header(jwt).unwrap();
        // let key = parsed_cert.public_key().subject_public_key.as_ref();
        // let key = match header.alg {
        //     jsonwebtoken::Algorithm::ES256 | jsonwebtoken::Algorithm::ES384 => {
        //         jsonwebtoken::DecodingKey::from_ec_der(key)
        //     }
        //     Algorithm::PS256
        //     | Algorithm::PS384
        //     | Algorithm::RS256
        //     | Algorithm::RS384
        //     | Algorithm::RS512 => jsonwebtoken::DecodingKey::from_rsa_der(key),
        //     Algorithm::EdDSA => jsonwebtoken::DecodingKey::from_ed_der(key),
        //     _ => panic!("{:?} not supported", header.alg),
        // };
        // let mut validation = Validation::default();
        // validation.required_spec_claims = Default::default();
        // validation.validate_exp = false;
        // validation.algorithms = vec![Algorithm::ES256, Algorithm::ES384];
        // let token = jsonwebtoken::decode::<AuthorizationRequest>(jwt, &key, &validation).unwrap();
        // println!("{token:?}");
    }
}
