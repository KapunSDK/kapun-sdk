package org.kapunsdk.trust.model

import kotlinx.serialization.Serializable

enum class CheckStatus { PASSED, FAILED, UNKNOWN, NOT_APPLICABLE }

enum class RootRecognition { RECOGNIZED, UNRECOGNIZED, UNKNOWN, NOT_APPLICABLE }

enum class AnchorOrigin { SDK_BUILT_IN, APP_CONFIGURED, REMOTE_LIST, USER_ADDED }

enum class TrustMethod { FEDERATION, EU, SWISS, X509, DID_WEB, DOMAIN, PROXIMITY, UNSUPPORTED }

enum class TrustReason {
    REQUEST_MALFORMED,
    SIGNATURE_MISSING,
    SIGNATURE_INVALID,
    CLIENT_ID_MISMATCH,
    CERTIFICATE_INVALID,
    FEDERATION_CHAIN_INVALID,
    ATTESTATION_INVALID,
    IDENTITY_INVALID,
    STATUS_INVALID,
    SCOPE_MISMATCH,
    CLAIMS_NOT_ALLOWED,
    REGISTRY_UNAVAILABLE,
    ORIGIN_MISMATCH,
    CREDENTIAL_CONFIGURATION_UNSUPPORTED,
}

@Serializable
data class AnchorSource(
    val origin: AnchorOrigin,
    val registryUrl: String? = null,
    val fetchedAtMillis: Long? = null,
)

@Serializable
data class AnchorEvidence(
    val identifier: String,
    val recognition: RootRecognition,
    val sources: List<AnchorSource> = emptyList(),
    val publicJwk: String? = null,
    val certificateFingerprint: String? = null,
    val environment: String? = null,
)

/** One RP proof path. An unavailable mandatory check blocks without declaring the request invalid. */
@Serializable
data class RpTrustEvaluation(
    val method: TrustMethod,
    val integrity: CheckStatus = CheckStatus.UNKNOWN,
    val validity: CheckStatus = CheckStatus.UNKNOWN,
    val rootRecognition: RootRecognition = RootRecognition.UNKNOWN,
    val authorization: CheckStatus = CheckStatus.NOT_APPLICABLE,
    val anchors: List<AnchorEvidence> = emptyList(),
    val reasons: List<TrustReason> = emptyList(),
    val lenient: Boolean = false,
) {
    val isInvalid: Boolean
        get() = integrity == CheckStatus.FAILED || validity == CheckStatus.FAILED || authorization == CheckStatus.FAILED

    val isBlocked: Boolean
        get() = isInvalid || authorization == CheckStatus.UNKNOWN || TrustReason.REGISTRY_UNAVAILABLE in reasons

    val isVerified: Boolean
        get() = integrity == CheckStatus.PASSED && validity == CheckStatus.PASSED && !lenient

    val isTrusted: Boolean
        get() = isVerified && rootRecognition in setOf(RootRecognition.RECOGNIZED, RootRecognition.NOT_APPLICABLE)

    internal fun rejected(reason: TrustReason): RpTrustEvaluation =
        copy(
            integrity = if (reason in signatureErrors) CheckStatus.FAILED else integrity,
            validity =
                if (reason in signatureErrors ||
                    reason == TrustReason.REGISTRY_UNAVAILABLE
                ) {
                    validity
                } else {
                    CheckStatus.FAILED
                },
            reasons = (reasons + reason).distinct(),
        )

    private companion object {
        val signatureErrors = setOf(TrustReason.SIGNATURE_INVALID, TrustReason.SIGNATURE_MISSING)
    }
}

internal fun RpTrustEvaluation.rejectedAgent(frameworkId: String): AgentInformation =
    AgentInformation(
        type = AgentType.VERIFIER,
        domain = "",
        displayName = "",
        logoUri = null,
        trustFrameworkId = frameworkId,
        isVerified = false,
        isTrusted = false,
        rpTrust = this,
    )
