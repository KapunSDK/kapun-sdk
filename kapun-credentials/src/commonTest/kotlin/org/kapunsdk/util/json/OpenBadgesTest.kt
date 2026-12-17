package org.kapunsdk.util.json

import org.kapunsdk.credentials.W3C
import org.kapunsdk.crypto.SoftwareKeyPair
import org.kapunsdk.util.Value
import kotlin.test.Test

class OpenBadgesTest {
    @Test
    fun `Creating an verifying an OpenBadge Credential should work`() {
        val issuerKey = SoftwareKeyPair()

        val credential =
            W3C.OpenBadge303.create(
                claims = Value.Object(mapOf()),
                keyId = "",
                key = TestSigner(issuerKey),
            )
    }
}
