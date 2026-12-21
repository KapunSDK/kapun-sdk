package org.kapunsdk.trustedAuthority

import org.kapunsdk.crypto.getX509FromJwt
import org.kapunsdk.dcql.Credential
import org.kapunsdk.dcql.TrustedAuthority
import org.kapunsdk.dcql.TrustedAuthorityMatcher
import org.kapunsdk.dcql.TrustedAuthorityQueryType
import org.kapunsdk.dcql.registerMatcher
import org.kapunsdk.dcql.sdjwt.decodeSdjwt
import kotlin.text.iterator

object AkiAuthorityMatcher : TrustedAuthorityMatcher {
    fun register() {
        registerMatcher(this)
    }

    override fun id(): String = "AkiSdJwtAuthorityMatcher"

    override fun matches(
        value: Credential,
        trustedAuthority: TrustedAuthority,
    ): Boolean? {
        if (value !is Credential.SdJwtCredential) {
            return null
        }
        val v = decodeSdjwt(value.v1.serialize())
        val x509Chain = getX509FromJwt(v.originalJwt) ?: return null
        for (c in x509Chain) {
            if (trustedAuthority.values.contains(c.authorityKeyIdentifier)) {
                return true
            }
        }
        return false
    }

    override fun queryType(): TrustedAuthorityQueryType = TrustedAuthorityQueryType.AUTHORITY_KEY_IDENTIFIER
}
