package org.kapunsdk.trust.framework.oidcfederation

import org.kapunsdk.trust.TrustAnchor
import org.kapunsdk.trust.framework.OidfTrustAnchorProvider
import org.kapunsdk.trust.model.AnchorOrigin
import org.kapunsdk.trust.model.AnchorSource

private val DEFAULT_TRUST_ANCHORS: List<String> =
    listOf(
        """{"kty":"EC","crv":"P-256","x":"HlgP6Ce_023fhGJWnLdILu83u-Fudi4MBesi6drVe2M","y":"VM1E-9_iPeuv0HLh1OFFKdBUTUOv1nBOO--UDfzGGjY"}""",
    )

class StaticOidfTrustAnchorProvider(
    // Cannonicalized JWKs (fields as ordered by josekit::jwk::to_public_key)
    private val trustAnchors: List<String> = DEFAULT_TRUST_ANCHORS,
) : OidfTrustAnchorProvider {
    override fun isTrusted(cannonicalizedJWK: TrustAnchor): Boolean = trustAnchors.contains(cannonicalizedJWK.key)

    override suspend fun evaluateAnchors(anchors: List<TrustAnchor>) =
        super.evaluateAnchors(anchors).map { evidence ->
            if (trustAnchors === DEFAULT_TRUST_ANCHORS && evidence.sources.isNotEmpty()) {
                evidence.copy(sources = listOf(AnchorSource(AnchorOrigin.SDK_BUILT_IN)))
            } else {
                evidence
            }
        }

    override fun getTrustAnchors(): List<TrustAnchor> =
        trustAnchors.map {
            TrustAnchor(key = it, sub = "")
        }
}
