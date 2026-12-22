package org.kapunsdk.trust.framework

import org.kapunsdk.trust.TrustAnchor
import org.kapunsdk.trust.model.AnchorEvidence
import org.kapunsdk.trust.model.AnchorOrigin
import org.kapunsdk.trust.model.AnchorSource
import org.kapunsdk.trust.model.RootRecognition

interface OidfTrustAnchorProvider : org.kapunsdk.trust.framework.TrustAnchorProvider<TrustAnchor> {
    suspend fun evaluateAnchors(anchors: List<TrustAnchor>): List<AnchorEvidence> =
        anchors.map { anchor ->
            val trusted = isTrusted(anchor)
            AnchorEvidence(
                identifier = anchor.sub,
                publicJwk = anchor.key,
                recognition = if (trusted) RootRecognition.RECOGNIZED else RootRecognition.UNRECOGNIZED,
                sources = if (trusted) listOf(AnchorSource(AnchorOrigin.APP_CONFIGURED)) else emptyList(),
            )
        }
}
