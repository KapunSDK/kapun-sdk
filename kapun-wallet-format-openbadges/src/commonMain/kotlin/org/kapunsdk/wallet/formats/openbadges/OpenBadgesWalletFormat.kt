/* Copyright 2026 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
without warranties or conditions of any kind, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
 */

package org.kapunsdk.wallet.formats.openbadges

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.kapunsdk.OpenBadgeParser
import org.kapunsdk.credentials.W3C
import org.kapunsdk.wallet.formats.WalletCredentialFormatImage
import org.kapunsdk.wallet.formats.WalletCredentialFormatInspection
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletCredentialPresentationOutput
import org.kapunsdk.wallet.formats.w3c.W3cWalletFormat
import uniffi.kapun_dcql_openbadges_rust.deserializeOpenBadges303FromStr
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.time.Instant

/** Installs Open Badges' DCQL parser into the shared DCQL runtime. */
object OpenBadgesWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "openbadges-3"
    override val metadataFormatIds: List<String> = listOf("OpenBadge303")
    override val protocolFormatIds: List<String> = listOf("ldp_vc", "openbadges_vc")
    override val dependencies: List<WalletCredentialFormatProvider> = listOf(W3cWalletFormat)

    override fun register() = OpenBadgeParser.register()

    override fun normalizePayload(payload: String): String =
        runCatching {
            val decoded = decodePayload(payload)
            runCatching { W3C.OpenBadge303.parseSerialized(decoded).originalString }
                .getOrElse { deserializeOpenBadges303FromStr(decoded).original }
        }.getOrDefault(payload)

    override fun createPresentations(
        credentials: List<WalletCredentialPresentationInput>,
        context: WalletCredentialPresentationContext,
    ): List<WalletCredentialPresentationOutput> =
        credentials.map { input ->
            val badge = W3C.OpenBadge303.parseSerialized(decodePayload(input.payload))
            WalletCredentialPresentationOutput(input.query.id, badge.asVerifiablePresentation().getOrThrow())
        }

    @OptIn(ExperimentalEncodingApi::class)
    override fun inspect(payload: String): WalletCredentialFormatInspection? =
        runCatching {
            val decoded = decodePayload(payload)
            val credential =
                runCatching { W3C.OpenBadge303.parseSerialized(decoded) }
                    .getOrElse {
                        deserializeOpenBadges303FromStr(
                            decoded,
                        ).let { W3C.OpenBadge303.parseSerialized(it.original) }
                    }
            val claimsJson = Json.encodeToString(credential.asJson())
            val claims = Json.parseToJsonElement(claimsJson).jsonObject
            WalletCredentialFormatInspection(
                documentType = credential.docType,
                claimsJson = claimsJson,
                issuedAtEpochSeconds =
                    claims["validFrom"]?.jsonPrimitive?.contentOrNull?.let {
                        Instant
                            .parse(
                                it,
                            ).epochSeconds
                    },
                expiresAtEpochSeconds =
                    claims["validUntil"]?.jsonPrimitive?.contentOrNull?.let {
                        Instant
                            .parse(
                                it,
                            ).epochSeconds
                    },
                signatureValid = credential.isSignatureValid(),
                previewImage = credential.pngBytes.let { WalletCredentialFormatImage(it, "image/png") },
            )
        }.getOrNull()

    @OptIn(ExperimentalEncodingApi::class)
    private fun decodePayload(payload: String): String =
        if (payload.trimStart().startsWith("{")) payload else Base64.UrlSafe.decode(payload).decodeToString()
}
