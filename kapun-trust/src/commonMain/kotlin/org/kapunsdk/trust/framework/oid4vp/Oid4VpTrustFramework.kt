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

package org.kapunsdk.trust.framework.oid4vp

import io.ktor.http.Url
import kotlinx.coroutines.CancellationException
import org.kapunsdk.credentials.SdJwt
import org.kapunsdk.credentials.core.SignatureCreator
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.crypto.SanType
import org.kapunsdk.crypto.getKidFromJwt
import org.kapunsdk.crypto.getX509FromJwt
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadata
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.trust.di.KapunTrustKoinComponent
import org.kapunsdk.trust.framework.DidWebTrustAnchorProvider
import org.kapunsdk.trust.framework.DocumentProvider
import org.kapunsdk.trust.framework.DomainTrustAnchorProvider
import org.kapunsdk.trust.framework.TrustFramework
import org.kapunsdk.trust.framework.ValidationInfo
import org.kapunsdk.trust.framework.X509TrustAnchorProvider
import org.kapunsdk.trust.model.AgentInformation
import org.kapunsdk.trust.model.AgentType
import org.kapunsdk.trust.model.AnchorEvidence
import org.kapunsdk.trust.model.AnchorOrigin
import org.kapunsdk.trust.model.AnchorSource
import org.kapunsdk.trust.model.CheckStatus
import org.kapunsdk.trust.model.RootRecognition
import org.kapunsdk.trust.model.RpTrustEvaluation
import org.kapunsdk.trust.model.TrustMethod
import org.kapunsdk.trust.model.TrustReason
import org.kapunsdk.util.Value

class IdentitySigner : SignatureCreator {
    override fun alg(): String = "none"

    override fun sign(bytes: ByteArray): ByteArray = ByteArray(0)
}

data class X509TrustInfo(
    val isTrusted: Boolean,
    val isValid: Boolean,
    val baseUrl: String?,
    val san: String,
)

data class DidWebTrustInfo(
    val isTrusted: Boolean,
    val isValid: Boolean,
)

const val OID4VP_BASIC_TRUST: String = "oid4vp_basic_trust"
const val EUDI_BASIC_TRUST: String = "eudi_basic_trust"

class Oid4VpTrustFramework(
    val documentProvider: DocumentProvider,
    val x509TrustAnchorProvider: X509TrustAnchorProvider = StaticX509TrustAnchorProvider(),
    val didWebTrustAnchorProvider: DidWebTrustAnchorProvider = StaticDidWebTrustAnchorProvider(),
    trustedDomains: List<String> = listOf(),
    val domainTrustAnchorProvider: DomainTrustAnchorProvider = StaticDomainTrustAnchorProvider(trustedDomains),
) : TrustFramework,
    KapunTrustKoinComponent {
    override val frameworkId: String
        get() = OID4VP_BASIC_TRUST

    override suspend fun getIssuerInformation(
        baseUrl: String,
        credentialConfigurationIds: List<String>,
        credentialIssuerMetadata: CredentialIssuerMetadata,
    ): AgentInformation {
        val host = runCatching { Url(baseUrl).host }.getOrDefault(baseUrl)
        val isTrusted = domainTrustAnchorProvider.isTrusted(host)
        val evaluation =
            RpTrustEvaluation(
                method = TrustMethod.DOMAIN,
                integrity = CheckStatus.PASSED,
                validity = CheckStatus.PASSED,
                rootRecognition = if (isTrusted) RootRecognition.RECOGNIZED else RootRecognition.UNRECOGNIZED,
                anchors =
                    listOf(
                        AnchorEvidence(
                            identifier = host,
                            recognition = if (isTrusted) RootRecognition.RECOGNIZED else RootRecognition.UNRECOGNIZED,
                            sources = if (isTrusted) listOf(AnchorSource(AnchorOrigin.APP_CONFIGURED)) else emptyList(),
                        ),
                    ),
            )
        val displayName =
            credentialIssuerMetadata.claims.display
                ?.firstOrNull()
                ?.name ?: baseUrl
        val displayLogo =
            credentialIssuerMetadata.claims.display
                ?.firstOrNull()
                ?.logo
                ?.uri
        val mutableMap = mutableMapOf<String, Value>()
        mutableMap.apply {
            put(
                "entityName",
                Value.Object(
                    mapOf(
                        "de" to Value.String(displayName),
                    ),
                ),
            )
            displayLogo?.let {
                put(
                    "logoUri",
                    Value.Object(
                        mapOf(
                            "de" to Value.String(it),
                        ),
                    ),
                )
            }
        }
        val identityJwt =
            SdJwt.create(
                Value.Object(
                    mutableMap,
                ),
                listOf(),
                "<unsigned>",
                key = IdentitySigner(),
                pubKeyJwk = null,
            )
        return AgentInformation(
            type = AgentType.ISSUER,
            domain = host,
            displayName = displayName,
            logoUri = displayLogo,
            isTrusted = evaluation.isTrusted,
            isVerified = evaluation.isVerified,
            identityTrust = identityJwt?.innerJwt?.originalSdjwt,
            trustFrameworkId = this.frameworkId,
            rpTrust = evaluation,
        )
    }

    override suspend fun getVerifierInformation(
        requestUri: String,
        presentationRequest: PresentationRequest,
        originalRequest: String?,
    ): AgentInformation {
        val kid = originalRequest?.let { getKidFromJwt(it) }
        val did = kid?.substringBefore('#')
        val certificate = originalRequest?.let { getX509FromJwt(it) }?.firstOrNull()
        val clientId = presentationRequest.clientId
        val evaluation =
            when {
                presentationRequest.certificateScheme != null -> {
                    x509TrustAnchorProvider.evaluateCertificate(presentationRequest, originalRequest, TrustMethod.X509)
                }

                did != null && did.startsWith("did:web:") && originalRequest != null -> {
                    evaluateDidWeb(clientId, originalRequest, kid)
                }

                clientId.startsWith("decentralized_identifier:did:web:") -> {
                    RpTrustEvaluation(TrustMethod.DID_WEB).rejected(TrustReason.SIGNATURE_MISSING)
                }

                certificate != null -> {
                    x509TrustAnchorProvider.evaluateCertificate(presentationRequest, originalRequest, TrustMethod.X509)
                }

                else -> {
                    RpTrustEvaluation(TrustMethod.UNSUPPORTED)
                }
            }
        val usingCertificate = evaluation.method == TrustMethod.X509
        val baseUrl = if (usingCertificate) certificate?.subject ?: requestUri else requestUri
        val name =
            presentationRequest.clientMetadata?.clientName
                ?: if (usingCertificate) clientId.substringAfter(':') else clientId

        val mutableMap = mutableMapOf<String, Value>()

        mutableMap.apply {
            put(
                "entityName",
                Value.Object(
                    mapOf(
                        "de" to
                            Value.String(
                                name,
                            ),
                    ),
                ),
            )
            presentationRequest.clientMetadata?.logoUri?.let {
                put(
                    "logoUri",
                    Value.Object(
                        mapOf(
                            "de" to Value.String(it),
                        ),
                    ),
                )
            }
        }

        val identityJwt =
            SdJwt.create(
                Value.Object(
                    mutableMap,
                ),
                listOf(),
                "<unsigned>",
                key = IdentitySigner(),
                pubKeyJwk = null,
            )
        return AgentInformation(
            type = AgentType.VERIFIER,
            domain = baseUrl,
            displayName =
            name,
            logoUri = presentationRequest.clientMetadata?.logoUri,
            isTrusted = evaluation.isTrusted,
            isVerified = evaluation.isVerified,
            rpTrust = evaluation,
            identityTrust = identityJwt?.innerJwt?.originalSdjwt,
            trustFrameworkId = this.frameworkId,
        )
    }

    private suspend fun evaluateDidWeb(
        clientId: String,
        request: String,
        kid: String,
    ): RpTrustEvaluation {
        val initial = RpTrustEvaluation(TrustMethod.DID_WEB)
        val did = kid.substringBefore('#')
        val signature =
            try {
                didWebTrustAnchorProvider.verifyJwt(request)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                return initial.rejected(TrustReason.REGISTRY_UNAVAILABLE)
            }
        if (!signature) return initial.rejected(TrustReason.SIGNATURE_INVALID)
        val signed = initial.copy(integrity = CheckStatus.PASSED)
        val claimed = clientId.removePrefix("decentralized_identifier:")
        if (claimed.startsWith("did:") && claimed != did) return signed.rejected(TrustReason.CLIENT_ID_MISMATCH)
        val trusted = didWebTrustAnchorProvider.isTrusted(kid)
        val recognition = if (trusted) RootRecognition.RECOGNIZED else RootRecognition.UNRECOGNIZED
        val sources = if (trusted) listOf(AnchorSource(AnchorOrigin.APP_CONFIGURED)) else emptyList()
        return signed.copy(
            validity = if (claimed == did) CheckStatus.PASSED else CheckStatus.UNKNOWN,
            rootRecognition = recognition,
            anchors = listOf(AnchorEvidence(did, recognition, sources)),
        )
    }

    override suspend fun validatePresentationRequest(presentationRequest: PresentationRequest): ValidationInfo =
        ValidationInfo(isValid = true)

    override suspend fun getAllowedDocuments(
        presentationRequest: PresentationRequest,
        includeUsedCredentials: Boolean,
    ): List<CredentialModel> {
        // Filter credentials by their used-state according to includeUsedCredentials
        return documentProvider
            .getAllCredentials()
            .filter { includeUsedCredentials || !it.isUsed }
    }
}

fun SanType.getString(): String =
    when (this) {
        is SanType.Dns -> this.v1
        is SanType.Uri -> this.v1
    }
