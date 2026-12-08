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

use std::collections::HashMap;

use kapun_credential_core_rust::models::VerifiableCredential;
use serde::{Deserialize, Serialize};

/// Presentation candidate with descriptor matches and values selected by the request.
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct PresentableCredential {
    pub credential: VerifiableCredential,
    pub descriptor_map: String,
    pub values: HashMap<String, String>,
    pub response_id: String,
}

#[uniffi::export]
pub fn hello_from_kapun_presentation_rust() {
    println!("Hello, world from Kapun Presentation Rust!");
}

#[doc(hidden)]
#[inline(never)]
pub fn uniffi_link_anchor() -> u8 {
    4
}

#[cfg(target_arch = "arm")]
#[used]
static _KEEP_EH_FRAME_STUBS: [unsafe extern "C" fn(); 2] = [
    kapun_util_rust::__register_frame,
    kapun_util_rust::__deregister_frame,
];

uniffi::setup_scaffolding!();
