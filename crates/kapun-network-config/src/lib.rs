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

//! Process-wide network settings for the SDK's Rust HTTP clients.
//!
//! This crate has no dependencies so that kapun-x509 can read the settings without depending on
//! kapun-util-rust: kapun-util-rust depends on openid-federation, which depends on heidi-jwt,
//! which depends on kapun-x509, so that would be a dependency cycle. Host applications set these
//! through the uniffi exports in kapun-util-rust's `network` module.

use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

static ALLOW_UNTRUSTED_TLS: AtomicBool = AtomicBool::new(false);
static USER_AGENT: Mutex<Option<String>> = Mutex::new(None);

/// Configure whether SDK-owned Rust networking may skip TLS certificate validation.
///
/// This is intended for development environments only. Host applications should keep this
/// disabled unless the user explicitly opted into untrusted connections.
pub fn set_untrusted_tls(allow: bool) {
    ALLOW_UNTRUSTED_TLS.store(allow, Ordering::Relaxed);
}

pub fn untrusted_tls_allowed() -> bool {
    ALLOW_UNTRUSTED_TLS.load(Ordering::Relaxed)
}

/// Configure the user-agent for SDK-owned Rust HTTP clients.
pub fn set_user_agent(user_agent: Option<String>) {
    if let Ok(mut current) = USER_AGENT.lock() {
        *current = user_agent;
    }
}

pub fn user_agent() -> Option<String> {
    USER_AGENT.lock().ok().and_then(|current| current.clone())
}
