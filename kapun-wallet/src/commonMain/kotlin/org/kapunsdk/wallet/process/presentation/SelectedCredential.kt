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

package org.kapunsdk.wallet.process.presentation

import kotlinx.serialization.json.Json
import org.kapunsdk.credentials.core.VerifiableCredential
import org.kapunsdk.credentials.models.credential.CredentialType
import org.kapunsdk.credentials.models.metadata.KeyMaterial
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadata
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.wallet.credentials.LocalizedKeyValue
import org.kapunsdk.wallet.credentials.credential.CredentialsRepository
import org.kapunsdk.wallet.credentials.identity.IdentityRepository
import org.kapunsdk.wallet.credentials.presentation.CredentialSelectionUiModel
import org.kapunsdk.wallet.extensions.decodeMetadata

/** Mutable only while collecting a selection and its signing inputs. */
internal class SelectedCredential {
    var credential: VerifiableCredential? = null
    var pin: String? = null
    var passphrase: String? = null
    var frostBlob: String? = null
    var verificationContent: String? = null
}

internal class SigningPrompts {
    val pin = mutableListOf<Map.Entry<String, CredentialSelectionUiModel>>()
    val passphrase = mutableListOf<Map.Entry<String, CredentialSelectionUiModel>>()
}

internal fun PresentationProcessKt.selectCredentials(
    mapping: Map<String, CredentialSelectionUiModel>,
    json: Json,
): SigningPrompts {
    // Changing a DCQL alternative replaces all previously selected queries and signing material.
    clearSelection()
    val prompts = SigningPrompts()
    for (entry in mapping) {
        val credential = entry.value.credential
        when (credential.decodeMetadata()?.keyMaterial) {
            is KeyMaterial.Cloud -> prompts.pin.add(entry)
            is KeyMaterial.Frost -> prompts.passphrase.add(entry)
            else -> Unit
        }
        putVerifiableCredential(entry.key, credential)
        val content =
            entry.value.values.map { attr ->
                LocalizedKeyValue(attr.attributeName, attr.attributeValue?.asString().orEmpty(), attr.label)
            }
        putVerificationContent(entry.key, json.encodeToString(content))
    }
    return prompts
}

/** The subset needed after signing. Never pass a PIN or FROST material to the activity log. */
internal class UsedCredential(
    val credential: VerifiableCredential,
    val content: String?,
) {
    fun markUsedIfRefreshable(
        identities: IdentityRepository,
        credentials: CredentialsRepository,
        json: Json,
    ) {
        val identity = identities.getById(credential.identityId) ?: return
        if (identity.tokens.refreshToken == null) return
        val metadata = credential.decodeMetadata() ?: return
        if (metadata.keyMaterial is KeyMaterial.Local.ClaimBased ||
            metadata.credentialType == CredentialType.BbsTermwise
        ) {
            return
        }
        val issuer = identity.issuer.credentialIssuerMetadata ?: return
        val issuerMetadata = runCatching { json.decodeFromString<CredentialIssuerMetadata>(issuer) }.getOrNull()
        if (issuerMetadata?.claims?.batchCredentialIssuance != null) {
            credentials.useCredential(credential.id)
        }
    }
}
