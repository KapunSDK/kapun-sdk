package org.kapunsdk.trust.framework.oid4vp

import org.kapunsdk.crypto.SanType
import org.kapunsdk.crypto.X509Certificate
import org.kapunsdk.crypto.base64UrlEncode
import org.kapunsdk.crypto.certificateIsCurrent
import org.kapunsdk.crypto.getX509FromJwt
import org.kapunsdk.crypto.sha256Rs
import org.kapunsdk.crypto.validateJwtWithPubKey
import org.kapunsdk.crypto.verifyChainWithTrustAnchors
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.trust.framework.X509TrustAnchorProvider
import org.kapunsdk.trust.model.AnchorEvidence
import org.kapunsdk.trust.model.CheckStatus
import org.kapunsdk.trust.model.RootRecognition
import org.kapunsdk.trust.model.RpTrustEvaluation
import org.kapunsdk.trust.model.TrustMethod
import org.kapunsdk.trust.model.TrustReason

private val schemes = setOf("x509_hash", "x509_san_dns", "x509_san_uri")

internal val PresentationRequest.certificateScheme: String?
    get() = clientIdScheme?.takeIf { it in schemes } ?: clientId.substringBefore(':', "").takeIf { it in schemes }

internal fun X509TrustAnchorProvider.evidence(root: X509Certificate): AnchorEvidence =
    AnchorEvidence(
        identifier = root.subject,
        recognition = RootRecognition.RECOGNIZED,
        sources = (this as? StaticX509TrustAnchorProvider)?.sourcesFor(root).orEmpty(),
        certificateFingerprint = base64UrlEncode(sha256Rs(root.originalCert)),
    )

internal fun X509TrustAnchorProvider.evaluateIssuerMetadata(
    jwt: String,
    method: TrustMethod,
): RpTrustEvaluation {
    val initial = RpTrustEvaluation(method)
    val certs = getX509FromJwt(jwt).orEmpty()
    val leaf = certs.firstOrNull() ?: return initial.rejected(TrustReason.CERTIFICATE_INVALID)
    if (!validateJwtWithPubKey(jwt, leaf.publicKey)) return initial.rejected(TrustReason.SIGNATURE_INVALID)
    val signed = initial.copy(integrity = CheckStatus.PASSED)
    if (!certs.all(::certificateIsCurrent)) return signed.rejected(TrustReason.CERTIFICATE_INVALID)

    val root = getRoot(certs)
    val trusted = if (this is StaticX509TrustAnchorProvider) root != null else verifyChain(certs)
    if (!trusted && this is StaticX509TrustAnchorProvider && hasCandidate(certs.last())) {
        return signed.rejected(TrustReason.CERTIFICATE_INVALID)
    }
    if (!trusted && certs.size > 1 && !verifyChainWithTrustAnchors(certs, listOf(certs.last()))) {
        return signed.rejected(TrustReason.CERTIFICATE_INVALID)
    }

    val recognition = if (trusted) RootRecognition.RECOGNIZED else RootRecognition.UNRECOGNIZED
    val evidenceCertificate = root ?: certs.last()
    val evidence =
        AnchorEvidence(
            identifier = evidenceCertificate.subject,
            recognition = recognition,
            sources =
                if (trusted &&
                    root != null
                ) {
                    (this as? StaticX509TrustAnchorProvider)?.sourcesFor(root).orEmpty()
                } else {
                    emptyList()
                },
            certificateFingerprint = base64UrlEncode(sha256Rs(evidenceCertificate.originalCert)),
        )
    return signed.copy(
        validity = CheckStatus.PASSED,
        rootRecognition = recognition,
        anchors = listOf(evidence),
    )
}

internal fun X509TrustAnchorProvider.evaluateCertificate(
    request: PresentationRequest,
    jwt: String?,
    method: TrustMethod,
): RpTrustEvaluation {
    val initial = RpTrustEvaluation(method)
    if (jwt == null) return initial.rejected(TrustReason.SIGNATURE_MISSING)
    val certs = getX509FromJwt(jwt).orEmpty()
    val leaf = certs.firstOrNull() ?: return initial.rejected(TrustReason.CERTIFICATE_INVALID)
    if (!validateJwtWithPubKey(jwt, leaf.publicKey)) return initial.rejected(TrustReason.SIGNATURE_INVALID)
    val signed = initial.copy(integrity = CheckStatus.PASSED)
    if (!certs.all(::certificateIsCurrent)) return signed.rejected(TrustReason.CERTIFICATE_INVALID)
    val scheme = request.certificateScheme
    val value = request.clientId.removePrefix("$scheme:")
    val matches =
        when (scheme) {
            "x509_hash" -> base64UrlEncode(sha256Rs(leaf.originalCert)) == value.trimEnd('=')
            "x509_san_uri" -> SanType.Uri(value) in leaf.san
            "x509_san_dns" -> SanType.Dns(value) in leaf.san
            else -> false
        }
    if (scheme != null && !matches) return signed.rejected(TrustReason.CLIENT_ID_MISMATCH)

    val root = getRoot(certs)
    val trusted = if (this is StaticX509TrustAnchorProvider) root != null else verifyChain(certs)
    if (!trusted && this is StaticX509TrustAnchorProvider && hasCandidate(certs.last())) {
        return signed.rejected(TrustReason.CERTIFICATE_INVALID)
    }
    // Check the supplied links independently of wallet recognition. A partial path
    // can be well formed while its issuing authority is unknown to this wallet.
    if (!trusted && certs.size > 1 && !verifyChainWithTrustAnchors(certs, listOf(certs.last()))) {
        return signed.rejected(TrustReason.CERTIFICATE_INVALID)
    }
    val recognition = if (trusted) RootRecognition.RECOGNIZED else RootRecognition.UNRECOGNIZED
    return signed.copy(
        validity = if (matches) CheckStatus.PASSED else CheckStatus.UNKNOWN,
        rootRecognition = recognition,
        anchors = if (trusted && root != null) listOf(evidence(root)) else emptyList(),
    )
}
