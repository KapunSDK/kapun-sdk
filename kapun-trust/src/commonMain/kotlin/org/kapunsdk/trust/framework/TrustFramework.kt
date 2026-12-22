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

package org.kapunsdk.trust.framework

import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.crypto.getX509FromJwt
import org.kapunsdk.crypto.validateJwtWithPubKey
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadata
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.trust.TrustFlow
import org.kapunsdk.trust.model.AgentInformation
import org.kapunsdk.trust.model.TrustAnchorInfo

interface TrustFramework {
    val frameworkId: String

    suspend fun getIssuerInformation(
        baseUrl: String,
        credentialConfigurationIds: List<String>,
        credentialIssuerMetadata: CredentialIssuerMetadata,
    ): AgentInformation?

    suspend fun getVerifierInformation(
        requestUri: String,
        presentationRequest: PresentationRequest,
        originalRequest: String?,
    ): AgentInformation?

    /** Only return null when this framework does not apply to the request. */
    suspend fun resolveVerifier(
        requestUri: String,
        presentationRequest: PresentationRequest,
        originalRequest: String?,
    ): TrustFlow? =
        getVerifierInformation(requestUri, presentationRequest, originalRequest)?.let { TrustFlow(it, this) }

    suspend fun validatePresentationRequest(
        presentationRequest: PresentationRequest,
    ): org.kapunsdk.trust.framework.ValidationInfo

    suspend fun getAllowedDocuments(
        presentationRequest: PresentationRequest,
        includeUsedCredentials: Boolean,
    ): List<CredentialModel>

    /** Saves a trust anchor after explicit user approval. Trust frameworks may ignore this. */
    fun saveTrustAnchor(trustAnchor: TrustAnchorInfo) = Unit

    /** Returns the configured trust anchors exposed by this framework. */
    fun getTrustAnchors(): List<TrustAnchorInfo> = emptyList()

    /** Removes a user-managed trust anchor. Trust frameworks may ignore this. */
    fun removeTrustAnchor(trustAnchor: TrustAnchorInfo) = Unit

    fun isMetadataSignatureTrustedX509(
        metadataJwt: String,
        trustAnchorProvider: org.kapunsdk.trust.framework.X509TrustAnchorProvider,
    ): Boolean {
        val certs = getX509FromJwt(metadataJwt)
        val isChainValid = certs?.let { trustAnchorProvider.verifyChain(it) } ?: false
        val isSigned =
            certs?.getOrNull(0)?.publicKey?.let {
                validateJwtWithPubKey(metadataJwt, it)
            } ?: false
        val isTrusted = isSigned and isChainValid
        return isTrusted
    }
}
