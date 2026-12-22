/* Copyright 2026 Ubique Innovation AG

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

// The settings live in kapun-network-config so that kapun-x509 can read them without a
// dependency cycle; this module re-exports them and exports the setters to the host languages.
pub use kapun_network_config::{untrusted_tls_allowed, user_agent};

/// Fetch configurations used by SDK-owned OpenID Federation requests.
#[cfg(feature = "oidf")]
pub struct SdkDefaultConfig;
#[cfg(feature = "oidf")]
pub struct SdkNoVerifyConfig;

#[cfg(feature = "oidf")]
impl openid_federation::FetchConfig for SdkDefaultConfig {
    const VERIFY_TLS: bool = true;

    fn user_agent() -> Option<String> {
        user_agent()
    }
}

#[cfg(feature = "oidf")]
impl openid_federation::FetchConfig for SdkNoVerifyConfig {
    const VERIFY_TLS: bool = false;

    fn user_agent() -> Option<String> {
        user_agent()
    }
}

/// Configure whether SDK-owned Rust networking may skip TLS certificate validation.
///
/// This is intended for development environments only. Host applications should keep this
/// disabled unless the user explicitly opted into untrusted connections.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn set_untrusted_tls(allow: bool) {
    kapun_network_config::set_untrusted_tls(allow);
}

/// Configure the user-agent for SDK-owned Rust HTTP clients.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn set_user_agent(user_agent: Option<String>) {
    kapun_network_config::set_user_agent(user_agent);
}
