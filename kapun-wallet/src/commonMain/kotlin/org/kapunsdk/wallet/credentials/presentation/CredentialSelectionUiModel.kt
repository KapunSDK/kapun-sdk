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

package org.kapunsdk.wallet.credentials.presentation

import org.kapunsdk.credentials.models.credential.CredentialType
import org.kapunsdk.credentials.models.metadata.KeyAssurance
import org.kapunsdk.visualization.oca.processing.ProcessedAttribute
import org.kapunsdk.wallet.credentials.identity.IdentityUiModel
import uniffi.kapun_credential_core_rust.VerifiableCredential
import uniffi.kapun_presentation_rust.PresentableCredential

data class CredentialSelectionUiModel(
    val credentialId: Long,
    val identityUiModel: IdentityUiModel,
    val values: List<ProcessedAttribute>,
    val format: CredentialType,
    val keyAssurance: KeyAssurance,
    val credential: VerifiableCredential,
    val presentableCredential: PresentableCredential? = null,
    val responseId: String,
    val requiresCryptographicHolderBinding: Boolean,
)
