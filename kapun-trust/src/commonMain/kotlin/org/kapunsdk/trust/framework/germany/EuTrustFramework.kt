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

package org.kapunsdk.trust.framework.germany

import io.ktor.http.Url
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.kapunsdk.credentials.SdJwt
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.crypto.getX509FromJwt
import org.kapunsdk.crypto.parseEncodedJwtPayload
import org.kapunsdk.crypto.validateJwtWithPubKey
import org.kapunsdk.dcql.ClaimsQuery
import org.kapunsdk.dcql.CredentialQuery
import org.kapunsdk.dcql.DcqlQuery
import org.kapunsdk.dcql.Meta
import org.kapunsdk.disallowedClaims
import org.kapunsdk.isSubset
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadata
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.trust.TrustFlow
import org.kapunsdk.trust.di.KapunTrustKoinComponent
import org.kapunsdk.trust.framework.ValidationInfo
import org.kapunsdk.trust.framework.oid4vp.IdentitySigner
import org.kapunsdk.trust.framework.oid4vp.certificateScheme
import org.kapunsdk.trust.framework.oid4vp.evaluateCertificate
import org.kapunsdk.trust.framework.oid4vp.evaluateIssuerMetadata
import org.kapunsdk.trust.framework.oid4vp.evidence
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
import org.kapunsdk.trust.model.rejectedAgent
import org.kapunsdk.trust.revocation.RevocationCheck
import org.kapunsdk.util.Value
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.util.extensions.transform
import org.koin.core.component.inject

const val EU_TRUST_FRAMEWORK_ID: String = "eudi_basic_trust"

class EuTrustFramework(
    private val documentProvider: org.kapunsdk.trust.framework.DocumentProvider,
    private val trustedDomains: List<String>,
    val trustAnchorProvider: org.kapunsdk.trust.framework.X509TrustAnchorProvider =
        org.kapunsdk.trust.framework.oid4vp
            .StaticX509TrustAnchorProvider(),
) : org.kapunsdk.trust.framework.TrustFramework,
    KapunTrustKoinComponent {
    override val frameworkId: String = org.kapunsdk.trust.framework.germany.EU_TRUST_FRAMEWORK_ID
    val revocationCheck: RevocationCheck = RevocationCheck()
    val json: Json by inject<Json>()

    init {
        // Add German-Registrar trust anchor
        trustAnchorProvider.addCertificate(
            "MIIBdTCCARugAwIBAgIUHsSmbGuWAVZVXjqoidqAVClGx4YwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQR2VybWFuIFJlZ2lzdHJhcjAeFw0yNTAzMzAxOTU4NTFaFw0yNjAzMzAxOTU4NTFaMBsxGTAXBgNVBAMMEEdlcm1hbiBSZWdpc3RyYXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASQWCESFd0Ywm9sK87XxqxDP4wOAadEKgcZFVX7npe3ALFkbjsXYZJsTGhVp0+B5ZtUao2NsyzJCKznPwTz2wJcoz0wOzAaBgNVHREEEzARgg9mdW5rZS13YWxsZXQuZGUwHQYDVR0OBBYEFMxnKLkGifbTKrxbGXcFXK6RFQd3MAoGCCqGSM49BAMCA0gAMEUCIQD4RiLJeuVDrEHSvkPiPfBvMxAXRC6PuExopUGCFdfNLQIgHGSa5u5ZqUtCrnMiaEageO71rjzBlov0YUH4+6ELioY=",
        )
        trustAnchorProvider.addCertificate(
            "MIICLzCCAdSgAwIBAgIUHyRjE466YA7tc888k03Ou2QodF4wCgYIKoZIzj0EAwIwKDELMAkGA1UEBhMCREUxGTAXBgNVBAMMEEdlcm1hbiBSZWdpc3RyYXIwHhcNMjYwMTE2MTExNTU0WhcNMjgwMTE2MTExNTU0WjAoMQswCQYDVQQGEwJERTEZMBcGA1UEAwwQR2VybWFuIFJlZ2lzdHJhcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMefY2X4ixfRkWEvp9grF2i21z6PKZsr8zzBaJ/+GnotCeH2cJ6GtLhxXhHfJjrETsMNIGhVaJoHoHcZTBHJrfyjgdswgdgwHQYDVR0OBBYEFKnCo9ovbaxU7s65TugsySwAg4AzMB8GA1UdIwQYMBaAFKnCo9ovbaxU7s65TugsySwAg4AzMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMCoGA1UdEgQjMCGGH2h0dHBzOi8vc2FuZGJveC5ldWRpLXdhbGxldC5vcmcwRgYDVR0fBD8wPTA7oDmgN4Y1GHRUcHM6Ly9zYW5kYm94LmV1ZGktd2FsbGV0Lm9yZy9zdGF0dXMtbWFuYWdlbWVudC9jcmwwCgYIKoZIzj0EAwIDSQAwRgIhAIY7ERpRrDRl0lr5H5uxjJ83JR4qua2sfPKxX+pl4Qw+AiEA2qL6LXVORA2r2VZjSEknfciwIG7laA12kjnyGAD3V/A=",
        )
    }

    override suspend fun getIssuerInformation(
        baseUrl: String,
        credentialConfigurationIds: List<String>,
        credentialIssuerMetadata: CredentialIssuerMetadata,
    ): AgentInformation? {
        val host = runCatching { Url(baseUrl).host }.getOrDefault(baseUrl)
        val evaluation =
            when (credentialIssuerMetadata) {
                is CredentialIssuerMetadata.Signed -> {
                    trustAnchorProvider.evaluateIssuerMetadata(
                        credentialIssuerMetadata.originalJwt,
                        TrustMethod.EU,
                    )
                }

                is CredentialIssuerMetadata.Unsigned -> {
                    val trusted = trustedDomains.contains(host)
                    val recognition =
                        if (trusted) {
                            RootRecognition.RECOGNIZED
                        } else {
                            RootRecognition.UNRECOGNIZED
                        }
                    RpTrustEvaluation(
                        method = TrustMethod.EU,
                        integrity = CheckStatus.PASSED,
                        validity = CheckStatus.PASSED,
                        rootRecognition = recognition,
                        anchors =
                            listOf(
                                AnchorEvidence(
                                    identifier = host,
                                    recognition = recognition,
                                    sources =
                                        if (trusted) {
                                            listOf(
                                                AnchorSource(AnchorOrigin.APP_CONFIGURED),
                                            )
                                        } else {
                                            emptyList()
                                        },
                                ),
                            ),
                    )
                }
            }
        if (!evaluation.isTrusted) return null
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
    ): AgentInformation? = resolveVerifier(requestUri, presentationRequest, originalRequest)?.agentInformation

    override suspend fun resolveVerifier(
        requestUri: String,
        presentationRequest: PresentationRequest,
        originalRequest: String?,
    ): TrustFlow? {
        val verifierAttestations = presentationRequest.verifierAttestations ?: return null
        if (presentationRequest.certificateScheme == null) return null
        val proof = trustAnchorProvider.evaluateCertificate(presentationRequest, originalRequest, TrustMethod.EU)
        if (proof.isBlocked) return TrustFlow(proof.rejectedAgent(frameworkId), this)
        val certs = getX509FromJwt(requireNotNull(originalRequest))
        val baseUrl = certs?.firstOrNull()?.subject ?: requestUri
        val name = presentationRequest.clientMetadata?.clientName ?: presentationRequest.clientId.substringAfter(':')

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
        val trustedStatements = mutableListOf<Value>()
        val authorities = mutableListOf<AnchorEvidence>()
        var failure = TrustReason.ATTESTATION_INVALID
        for (attestation in verifierAttestations) {
            val att = attestation["data"].asString() ?: continue
            val attestationCerts = getX509FromJwt(att) ?: continue
            if (attestationCerts.isEmpty()) {
                continue
            }
            val isTrusted = trustAnchorProvider.isTrusted(attestationCerts)
            if (!isTrusted) {
                continue
            }
            val verifiedJwt = validateJwtWithPubKey(att, attestationCerts[0].publicKey)
            if (!verifiedJwt) {
                continue
            }
            val jwtPayloadString = parseEncodedJwtPayload(att) ?: continue
            val jwtPayload = runCatching { json.parseToJsonElement(jwtPayloadString) }.getOrNull() ?: continue
            val subject =
                kotlin.runCatching { jwtPayload.jsonObject["sub"]?.jsonPrimitive?.content }.getOrNull() ?: continue
            val prSubject = certs?.getOrNull(0)?.subject ?: continue
            if (subject != prSubject) {
                continue
            }
            val statusListUri =
                kotlin
                    .runCatching {
                        jwtPayload.jsonObject["status"]
                            ?.jsonObject
                            ?.get(
                                "status_list",
                            )?.jsonObject
                            ?.get("uri")
                            ?.jsonPrimitive
                            ?.content
                    }.getOrNull()
                    ?: continue
            val statusListIndex =
                kotlin
                    .runCatching {
                        jwtPayload.jsonObject["status"]
                            ?.jsonObject
                            ?.get(
                                "status_list",
                            )?.jsonObject
                            ?.get("idx")
                            ?.jsonPrimitive
                            ?.int
                    }.getOrNull()
                    ?: continue
            val isRevoked = revocationCheck.check(statusListUri, statusListIndex)
            if (isRevoked) {
                failure = TrustReason.STATUS_INVALID
                continue
            }
            trustedStatements.add(attestation)
            trustAnchorProvider.getRoot(attestationCerts)?.let { authorities += trustAnchorProvider.evidence(it) }
        }
        if (trustedStatements.isEmpty()) {
            return TrustFlow(proof.rejected(failure).rejectedAgent(frameworkId), this)
        }
        // Only these attestations can authorize claims or select documents for this request.
        val validatedRequest = presentationRequest.copy(verifierAttestations = trustedStatements)
        val validation = validatePresentationRequest(validatedRequest)
        val evaluation =
            proof.copy(
                anchors = (proof.anchors + authorities).distinct(),
                authorization = if (validation.isValid) CheckStatus.PASSED else CheckStatus.FAILED,
                reasons =
                    when (validation.errorInfo) {
                        null -> emptyList()
                        "overasking" -> listOf(TrustReason.CLAIMS_NOT_ALLOWED)
                        else -> listOf(TrustReason.REQUEST_MALFORMED)
                    },
            )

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
        val agent =
            AgentInformation(
                type = AgentType.VERIFIER,
                domain = baseUrl,
                displayName = name,
                logoUri = presentationRequest.clientMetadata?.logoUri,
                isTrusted = evaluation.isTrusted,
                isVerified = evaluation.isVerified,
                rpTrust = evaluation,
                identityTrust = identityJwt?.innerJwt?.originalSdjwt,
                trustFrameworkId = this.frameworkId,
            )
        return TrustFlow(agent, this, validatedRequest)
    }

    override suspend fun validatePresentationRequest(presentationRequest: PresentationRequest): ValidationInfo {
        // Ignore dif pex, only validate dcql
        if (presentationRequest.dcqlQuery == null && presentationRequest.presentationDefinition != null) {
            return ValidationInfo(isValid = true)
        } else if (presentationRequest.dcqlQuery == null && presentationRequest.presentationDefinition == null) {
            return ValidationInfo(isValid = false, errorInfo = "invalid_request")
        }
        val verifierAttestations =
            presentationRequest.verifierAttestations
                ?: return ValidationInfo(isValid = false, errorInfo = "no_attestations")
        val overaskingFields = mutableListOf<ClaimsQuery>()
        for (attestation in verifierAttestations) {
            val att = attestation["data"].asString() ?: continue
            val jwtPayloadString = parseEncodedJwtPayload(att) ?: continue
            val jwtPayload = runCatching { json.decodeFromString<Value>(jwtPayloadString) }.getOrNull() ?: continue

            val dcqlRegister =
                DcqlQuery(
                    createIdForCredential(jwtPayload["credentials"].transform() ?: emptyList()),
                    jwtPayload["credential_sets"].transform(),
                )
            if (presentationRequest.dcqlQuery?.isSubset(dcqlRegister) == true) {
                return ValidationInfo(isValid = true)
            }
            overaskingFields.addAll(presentationRequest.dcqlQuery?.disallowedClaims(dcqlRegister) ?: emptyList())
        }
        return ValidationInfo(isValid = false, disallowedProperties = overaskingFields, errorInfo = "overasking")
    }

    override suspend fun getAllowedDocuments(
        presentationRequest: PresentationRequest,
        includeUsedCredentials: Boolean,
    ): List<CredentialModel> {
        val verifierAttestations = presentationRequest.verifierAttestations ?: return emptyList()
        val credentials = mutableListOf<CredentialModel>()
        for (attestation in verifierAttestations) {
            val att = attestation["data"].asString() ?: continue
            val jwtPayloadString = parseEncodedJwtPayload(att) ?: continue
            val jwtPayload = runCatching { json.decodeFromString<Value>(jwtPayloadString) }.getOrNull() ?: continue

            val dcqlRegister =
                DcqlQuery(
                    createIdForCredential(jwtPayload["credentials"].transform() ?: emptyList()),
                    jwtPayload["credential_sets"].transform(),
                )
            for (cq in dcqlRegister.credentials ?: emptyList()) {
                when (cq.meta) {
                    is Meta.SdjwtVc -> {
                        for (vct in (cq.meta as Meta.SdjwtVc).vctValues) {
                            credentials += documentProvider.getCredentialsByDocType(vct, includeUsedCredentials)
                        }
                    }

                    is Meta.IsoMdoc -> {
                        credentials +=
                            documentProvider.getCredentialsByDocType(
                                (cq.meta as Meta.IsoMdoc).doctypeValue,
                                includeUsedCredentials,
                            )
                    }

                    else -> {}
                }
            }
        }
        return credentials
    }
}

fun createIdForCredential(cq: List<Value>): List<CredentialQuery> {
    val queries = mutableListOf<CredentialQuery>()
    var index = 0
    for (v in cq) {
        queries.add(
            CredentialQuery(
                id = "$index",
                format = v["format"].transform() ?: continue,
                multiple = v["multiple"].transform(),
                meta = v["meta"].transform(),
                trustedAuthorities = v["trusted_authorities"].transform(),
                requireCryptographicHolderBinding = v["require_cryptographic_holder_binding"].transform(),
                claims = v["claims"].transform(),
                claimSets = v["claim_sets"].transform(),
            ),
        )
        index += 1
    }
    return queries
}
