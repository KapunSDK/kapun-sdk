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
//! This module defines functions to allow the format agnostic presentation process. The
//! format specific implementations are in the respective modules.


#[cfg(feature = "reqwest")]
use crate::agents::AgentInfo;
#[cfg(feature = "reqwest")]
use crate::get_reqwest_client;
use crate::ApiError;

#[cfg(feature = "reqwest")]
use helper::{ARWrapper, PresentationData};
use kapun_util_rust::value::Value;
use reqwest::Url;

pub mod helper;
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg(feature = "reqwest")]
pub struct PresentationMetadata {
    authorization_request: Value,
    agent_info: AgentInfo,
    original_jwt: String,
}
#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
#[cfg(all(feature = "reqwest"))]
pub async fn parse_presentation_offer(
    blob: String,
) -> Result<PresentationMetadata, crate::ApiError> {
    let Ok(client) = get_reqwest_client().build() else {
        return Err(anyhow::anyhow!("client failed to build").into());
    };

    let (authorization_request, agent_info, original_jwt) =
        if let Ok(presentation_data) = blob.parse::<PresentationData>() {
            presentation_data
                .fetch_authorization_request(&client)
                .await?
        } else if let Ok(url) = blob.parse::<Url>() {
            let ARWrapper(authorization_request, agent_info, original) =
                ARWrapper::from_url_async(url).await?;
            (authorization_request, agent_info, original)
        } else if let Ok(value) = serde_json::from_str(&blob) {
            (
                value,
                AgentInfo {
                    r#type: crate::agents::AgentType::Verifier {
                        trust_chain: vec![],
                    },
                    name: String::default(),
                    domain: String::default(),
                    trust_anchor: String::default(),
                    valid: true,
                    trusted: false,
                },
                blob,
            )
        } else {
            AgentInfo::from_auth_request(blob)
                .await
                .map_err(|e| anyhow::anyhow!(e))?
        };

    Ok(PresentationMetadata {
        authorization_request,
        agent_info,
        original_jwt,
    })
}

#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
#[cfg(all(feature = "uniffi", feature = "reqwest"))]
pub async fn initialize_proximity(jwt: String) -> Result<PresentationMetadata, crate::ApiError> {
    let (authorization_request, agent_info, original_jwt) = AgentInfo::from_auth_request(jwt)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    Ok(PresentationMetadata {
        authorization_request,
        agent_info,
        original_jwt,
    })
}

/// Check if cryptographic holder binding is required based on the authorization request.
/// According to OpenID4VP spec, when require_cryptographic_holder_binding is set to false,
/// no proof needs to be sent.
fn is_cryptographic_holder_binding_required(authorization_request: &Value) -> bool {
    // Check if there's a DCQL query with require_cryptographic_holder_binding set to false
    if let Some(dcql_query) = authorization_request.get("dcql_query") {
        if let Some(credentials) = dcql_query.get("credentials").and_then(|c| c.as_array()) {
            // Check if any credential query has require_cryptographic_holder_binding set to false
            for credential_query in credentials {
                if let Some(Value::Boolean(false)) =
                    credential_query.get("require_cryptographic_holder_binding")
                {
                    // Check if the value is a boolean false
                    return false;
                }
            }
        }
    }

    // Default to requiring cryptographic holder binding if not specified
    true
}
