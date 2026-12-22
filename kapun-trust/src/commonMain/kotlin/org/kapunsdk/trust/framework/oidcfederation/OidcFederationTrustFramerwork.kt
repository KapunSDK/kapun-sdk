package org.kapunsdk.trust.framework.oidcfederation

import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.request.get
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadata
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.trust.FederationException
import org.kapunsdk.trust.framework.DocumentProvider
import org.kapunsdk.trust.framework.OidfTrustAnchorProvider
import org.kapunsdk.trust.framework.TrustFramework
import org.kapunsdk.trust.framework.ValidationInfo
import org.kapunsdk.trust.model.AgentInformation
import org.kapunsdk.trust.model.AgentType
import org.kapunsdk.trust.model.CheckStatus
import org.kapunsdk.trust.model.RootRecognition
import org.kapunsdk.trust.model.RpTrustEvaluation
import org.kapunsdk.trust.model.TrustAnchorInfo
import org.kapunsdk.trust.model.TrustMethod
import org.kapunsdk.trust.model.TrustReason
import org.kapunsdk.trust.model.rejectedAgent
import org.kapunsdk.trust.oidcfTrustChainFromPresentationRequest
import org.kapunsdk.trust.oidcfTrustChainFromUrl
import org.kapunsdk.util.log.Logger
import kotlin.io.encoding.Base64

const val OIDC_FEDERATION_TRUST_FRAMEWORK_ID: String = "oidc_federation_framework"

class OidcFederationTrustFramerwork(
    val documentProvider: DocumentProvider? = null,
    val oidfTrustAnchorProvider: OidfTrustAnchorProvider = StaticOidfTrustAnchorProvider(),
    private val lenientTrustChainVerification: () -> Boolean = { false },
    private val httpClient: HttpClient? = null,
) : TrustFramework {
    override val frameworkId: String
        get() = OIDC_FEDERATION_TRUST_FRAMEWORK_ID

    override suspend fun getIssuerInformation(
        baseUrl: String,
        credentialConfigurationIds: List<String>,
        credentialIssuerMetadata: CredentialIssuerMetadata,
    ): AgentInformation? {
        // TODO: get credentialIssuerMetadata from here instead of fetching it earlier.
        val trustInfoResult =
            runCatching {
                oidcfTrustChainFromUrl(
                    credentialIssuerMetadata.claims.credentialIssuer,
                    lenientTrustChainVerification(),
                )
            }
        val trustInfo =
            trustInfoResult.getOrElse { error ->
                Logger("Federation").error("Federation failed, skipping it", error)
                return null
            }

        val anchors = oidfTrustAnchorProvider.evaluateAnchors(trustInfo.trustAnchorKeys.distinct())
        anchors.filter { it.recognition == RootRecognition.UNRECOGNIZED }.forEach { anchor ->
            anchor.publicJwk?.let {
                oidfTrustAnchorProvider.onInvalidTrustAnchor(org.kapunsdk.trust.TrustAnchor(it, anchor.identifier))
            }
        }
        val supported =
            credentialConfigurationIds.all {
                trustInfo.leaf.credentialConfigurationsSupported?.contains(it) ?: false
            }
        val rootRecognition =
            when {
                anchors.any { it.recognition == RootRecognition.RECOGNIZED } -> RootRecognition.RECOGNIZED

                anchors.isEmpty() ||
                    anchors.any {
                        it.recognition == RootRecognition.UNKNOWN
                    }
                -> RootRecognition.UNKNOWN

                else -> RootRecognition.UNRECOGNIZED
            }
        val evaluation =
            RpTrustEvaluation(
                method = TrustMethod.FEDERATION,
                integrity = CheckStatus.PASSED,
                validity = if (supported) CheckStatus.PASSED else CheckStatus.FAILED,
                rootRecognition = rootRecognition,
                anchors = anchors,
                reasons =
                    buildList {
                        if (!supported) add(TrustReason.CREDENTIAL_CONFIGURATION_UNSUPPORTED)
                        if (rootRecognition == RootRecognition.UNKNOWN) add(TrustReason.REGISTRY_UNAVAILABLE)
                    },
                lenient = lenientTrustChainVerification(),
            )
        val untrustedAnchor =
            anchors.firstOrNull {
                it.recognition != RootRecognition.RECOGNIZED && it.publicJwk != null
            }

        return AgentInformation(
            type = AgentType.ISSUER,
            domain = trustInfo.leaf.domain,
            displayName = trustInfo.leaf.displayName,
            trustFrameworkId = OIDC_FEDERATION_TRUST_FRAMEWORK_ID,
            logoUri = downloadLogo(trustInfo.leaf.logoUri),
            isTrusted = evaluation.isTrusted,
            isVerified = evaluation.isVerified,
            rpTrust = evaluation,
            identityTrust = null,
            issuanceTrust = trustInfo.subordinateStatements.joinToString(separator = "\n"),
            verificationTrust = null,
            untrustedTrustAnchor =
                untrustedAnchor?.publicJwk?.let {
                    TrustAnchorInfo(it, untrustedAnchor.identifier, frameworkId)
                },
        )
    }

    override suspend fun getVerifierInformation(
        requestUri: String,
        presentationRequest: PresentationRequest,
        originalRequest: String?,
    ): AgentInformation? {
        if (!presentationRequest.clientId.startsWith("openid_federation:") &&
            presentationRequest.clientIdScheme !in setOf("openid_federation", "entity_id")
        ) {
            return null
        }

        val lenient = lenientTrustChainVerification()
        val initial = RpTrustEvaluation(TrustMethod.FEDERATION, lenient = lenient)
        val request =
            originalRequest ?: return initial.rejected(TrustReason.SIGNATURE_MISSING).rejectedAgent(frameworkId)
        val trustInfo =
            try {
                oidcfTrustChainFromPresentationRequest(request, lenient)
            } catch (error: FederationException) {
                val reason =
                    when (error) {
                        is FederationException.JwtParsingFailed -> TrustReason.REQUEST_MALFORMED
                        is FederationException.FetchingFailed -> TrustReason.REGISTRY_UNAVAILABLE
                        is FederationException.InvalidClientId -> TrustReason.CLIENT_ID_MISMATCH
                        is FederationException.InvalidRequestSignature -> TrustReason.SIGNATURE_INVALID
                        is FederationException.ValidationFailed -> TrustReason.FEDERATION_CHAIN_INVALID
                    }
                return initial.rejected(reason).rejectedAgent(frameworkId)
            }
        val anchors = oidfTrustAnchorProvider.evaluateAnchors(trustInfo.trustAnchorKeys.distinct())
        val selected = anchors.firstOrNull { it.recognition == RootRecognition.RECOGNIZED }
        val unavailable = anchors.isEmpty() || anchors.any { it.recognition == RootRecognition.UNKNOWN }
        val recognition =
            when {
                selected != null -> RootRecognition.RECOGNIZED
                unavailable -> RootRecognition.UNKNOWN
                else -> RootRecognition.UNRECOGNIZED
            }
        val lookupFailed = recognition == RootRecognition.UNKNOWN
        val evaluation =
            initial.copy(
                integrity = CheckStatus.PASSED,
                validity = CheckStatus.PASSED,
                rootRecognition = recognition,
                anchors = selected?.let { listOf(it) } ?: anchors,
                reasons = if (lookupFailed) listOf(TrustReason.REGISTRY_UNAVAILABLE) else emptyList(),
            )
        val candidate =
            anchors.firstOrNull {
                it.recognition != RootRecognition.RECOGNIZED && it.publicJwk != null
            }
        return AgentInformation(
            type = AgentType.VERIFIER,
            domain = trustInfo.leaf.domain,
            displayName = trustInfo.leaf.displayName,
            trustFrameworkId = OIDC_FEDERATION_TRUST_FRAMEWORK_ID,
            logoUri = downloadLogo(trustInfo.leaf.logoUri),
            isTrusted = evaluation.isTrusted,
            isVerified = evaluation.isVerified,
            rpTrust = evaluation,
            identityTrust = null,
            issuanceTrust = null,
            verificationTrust = trustInfo.subordinateStatements.joinToString(separator = "\n"),
            untrustedTrustAnchor =
                candidate?.let {
                    TrustAnchorInfo(
                        requireNotNull(it.publicJwk),
                        it.identifier,
                        frameworkId,
                    )
                },
        )
    }

    override fun saveTrustAnchor(trustAnchor: TrustAnchorInfo) {
        if (trustAnchor.trustFrameworkId != frameworkId) {
            return
        }
        oidfTrustAnchorProvider.addTrustAnchor(
            org.kapunsdk.trust.TrustAnchor(trustAnchor.key, trustAnchor.subject),
        )
    }

    override fun getTrustAnchors(): List<TrustAnchorInfo> {
        val userTrustAnchors = oidfTrustAnchorProvider.getUserTrustAnchors().toSet()
        return oidfTrustAnchorProvider
            .getTrustAnchors()
            .distinct()
            .map { it.toTrustAnchorInfo(isRemovable = it in userTrustAnchors) }
    }

    override fun removeTrustAnchor(trustAnchor: TrustAnchorInfo) {
        if (trustAnchor.trustFrameworkId != frameworkId || !trustAnchor.isRemovable) {
            return
        }
        oidfTrustAnchorProvider.removeTrustAnchor(
            org.kapunsdk.trust.TrustAnchor(trustAnchor.key, trustAnchor.subject),
        )
    }

    private fun org.kapunsdk.trust.TrustAnchor.toTrustAnchorInfo(isRemovable: Boolean = true) =
        TrustAnchorInfo(
            key = key,
            subject = sub,
            trustFrameworkId = OIDC_FEDERATION_TRUST_FRAMEWORK_ID,
            isRemovable = isRemovable,
        )

    private suspend fun downloadLogo(logoUri: String?): String? {
        if (logoUri == null || logoUri.startsWith("data:")) {
            return logoUri
        }
        val client = httpClient ?: return logoUri

        return runCatching {
            val response = client.get(logoUri)
            val contentType =
                response.headers[io.ktor.http.HttpHeaders.ContentType]
                    ?.substringBefore(';')
                    ?.takeIf { it.startsWith("image/") }
                    ?: return@runCatching logoUri
            val data = response.body<ByteArray>()
            "data:$contentType;base64,${Base64.encode(data)}"
        }.getOrDefault(logoUri)
    }

    override suspend fun validatePresentationRequest(presentationRequest: PresentationRequest): ValidationInfo {
        // No concept of semantic correctness of a presentation request in this trust framework.
        return ValidationInfo(isValid = true)
    }

    override suspend fun getAllowedDocuments(
        presentationRequest: PresentationRequest,
        includeUsedCredentials: Boolean,
    ): List<CredentialModel> {
        // No concept of filtering credentials based on presentation request in this trust framework.
        return documentProvider?.getAllCredentials().orEmpty()
    }
}
