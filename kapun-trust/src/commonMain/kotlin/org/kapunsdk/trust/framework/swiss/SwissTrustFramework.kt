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

package org.kapunsdk.trust.framework.swiss

import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadata
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.trust.di.KapunTrustKoinComponent
import org.kapunsdk.trust.framework.DocumentProvider
import org.kapunsdk.trust.framework.TrustFramework
import org.kapunsdk.trust.framework.ValidationInfo
import org.kapunsdk.trust.framework.swiss.extensions.toAgentInformation
import org.kapunsdk.trust.framework.swiss.model.TrustData
import org.kapunsdk.trust.framework.swiss.model.TrustedIdentity
import org.kapunsdk.trust.model.AgentInformation
import org.kapunsdk.trust.model.AgentType
import org.koin.core.component.inject

const val SWISS_TRUST_FRAMEWORK_ID: String = "swiss_trust_framework"

class SwissTrustFramework(
    private val documentProvider: DocumentProvider,
    private val configuration: SwissTrustConfiguration = SwissTrustConfiguration(),
) : TrustFramework,
    KapunTrustKoinComponent {
    constructor(
        documentProvider: DocumentProvider,
        trustedStatementIssuers: List<String>,
        trustStatementApiBaseUrls: List<String>,
    ) : this(
        documentProvider,
        SwissTrustConfiguration(trustedStatementIssuers, trustStatementApiBaseUrls),
    )

    override val frameworkId: String
        get() = SWISS_TRUST_FRAMEWORK_ID

    private val trustRepository by inject<SwissTrustRepository>()

    override suspend fun getIssuerInformation(
        baseUrl: String,
        credentialConfigurationIds: List<String>,
        credentialIssuerMetadata: CredentialIssuerMetadata,
    ): AgentInformation? {
        if (credentialIssuerMetadata is CredentialIssuerMetadata.Signed) {
            return trustRepository.getIssuerInformationFromSignedMetadata(credentialIssuerMetadata, configuration)
        }

        return null
    }

    override suspend fun getVerifierInformation(
        requestUri: String,
        presentationRequest: PresentationRequest,
        originalRequest: String?,
    ): AgentInformation? {
        val trustData =
            trustRepository.getVerificationTrustData(
                requestUri,
                presentationRequest,
                originalRequest,
                configuration,
            )
                ?: return null
        val evaluation = trustData.rpTrust
        val agentInformation =
            fromTrustData(trustData).copy(
                rpTrust = evaluation,
                isTrusted = evaluation?.isTrusted ?: trustData.isTrusted,
                isVerified = evaluation?.isVerified ?: trustData.isVerified,
            )
        return if (trustData.identity == null) {
            agentInformation.copy(
                displayName = presentationRequest.clientMetadata?.clientName ?: agentInformation.displayName,
                logoUri = presentationRequest.clientMetadata?.logoUri ?: agentInformation.logoUri,
            )
        } else {
            agentInformation
        }
    }

    override suspend fun validatePresentationRequest(presentationRequest: PresentationRequest): ValidationInfo =
        trustRepository.validatePresentationRequest(presentationRequest, configuration)

    override suspend fun getAllowedDocuments(
        presentationRequest: PresentationRequest,
        includeUsedCredentials: Boolean,
    ): List<CredentialModel> {
        // TODO UBMW: Filter the documents based on the presentation request
        return documentProvider
            .getAllCredentials()
            .filter { includeUsedCredentials || it.isUsed == false }
    }

    private fun fromTrustData(trustData: TrustData) =
        fromTrustData(
            identity = trustData.identity,
            baseUrl = trustData.baseUrl,
            type =
                when (trustData) {
                    is TrustData.Issuance -> AgentType.ISSUER
                    is TrustData.Verification -> AgentType.VERIFIER
                },
            isTrusted = trustData.isTrusted,
            trustData = trustData,
        )

    private fun fromTrustData(
        identity: TrustedIdentity?,
        baseUrl: String,
        type: AgentType,
        isTrusted: Boolean,
        trustData: TrustData,
    ): AgentInformation = identity.toAgentInformation(type, baseUrl, isTrusted, trustData, this.frameworkId)
}
