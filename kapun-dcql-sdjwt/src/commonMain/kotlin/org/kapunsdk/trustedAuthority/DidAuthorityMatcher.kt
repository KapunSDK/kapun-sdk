package org.kapunsdk.trustedAuthority

import org.kapunsdk.crypto.getKidFromJwt
import org.kapunsdk.dcql.Credential
import org.kapunsdk.dcql.TrustedAuthority
import org.kapunsdk.dcql.TrustedAuthorityMatcher
import org.kapunsdk.dcql.TrustedAuthorityQueryType
import org.kapunsdk.dcql.registerMatcher
import org.kapunsdk.dcql.sdjwt.decodeSdjwt
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get

object DidAuthorityMatcher : TrustedAuthorityMatcher {
    fun register() {
        registerMatcher(this)
    }

    override fun id(): String = "DidSdJwtAuthorityMatcher"

    override fun matches(
        value: Credential,
        trustedAuthority: TrustedAuthority,
    ): Boolean? {
        return when (value) {
            is Credential.SdJwtCredential -> {
                val jwt = decodeSdjwt(value.v1.serialize())
                val kid = getKidFromJwt(jwt.originalJwt)
                val did = kid?.split("#")?.firstOrNull()
                val issuer = jwt.claims["iss"].asString() ?: did ?: return false
                trustedAuthority.values.contains(issuer)
            }

            else -> {
                null
            }
        }
    }

    override fun queryType(): TrustedAuthorityQueryType = TrustedAuthorityQueryType.DECENTRALIZED_IDENTIFIER
}
