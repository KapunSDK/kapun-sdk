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

package org.kapunsdk.wallet.formats.w3c

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.kapunsdk.W3CParser
import org.kapunsdk.credentials.sdjwt.SdJwtVcSignatureResolver
import org.kapunsdk.wallet.formats.WalletCredentialFormatInspection
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletCredentialPresentationOutput
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.sdjwt.SdJwtWalletFormat
import uniffi.kapun_dcql_w3c_rust.parseW3cSdJwt
import uniffi.kapun_dcql_w3c_rust.sdjwtBuilderFromW3c
import org.kapunsdk.getVpToken

/** Installs W3C SD-JWT's DCQL parser into the shared DCQL runtime. */
object W3cWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "w3c-sd-jwt"
    override val metadataFormatIds: List<String> = listOf("W3C_VCDM")
    override val protocolFormatIds: List<String> = listOf("vc+sd-jwt")
    override val protocolFormatPriority: Int = 1
    override val dependencies: List<WalletCredentialFormatProvider> = listOf(SdJwtWalletFormat)

    override fun register() = W3CParser.register()

    override fun createPresentations(
        credentials: List<WalletCredentialPresentationInput>,
        context: WalletCredentialPresentationContext,
    ): List<WalletCredentialPresentationOutput> =
        credentials.map { input ->
            val w3c = parseW3cSdJwt(input.payload)
            val token =
                sdjwtBuilderFromW3c(w3c)
                    .getVpToken(
                        w3c.json,
                        input.query,
                        context.audience,
                        input.transactionData,
                        context.transactionDataSpecVersion,
                        context.nonce,
                        input.signer,
                    ).getOrThrow()
            WalletCredentialPresentationOutput(input.query.id, token)
        }

    override fun inspect(payload: String): WalletCredentialFormatInspection? =
        runCatching {
            val credential = parseW3cSdJwt(payload)
            val claimsJson = Json.encodeToString(credential.json)
            val claims = Json.parseToJsonElement(claimsJson).jsonObject
            if (!claims.containsKey("@context")) return null
            val render = claims["render"] as? JsonObject
            WalletCredentialFormatInspection(
                documentType = credential.doctype,
                claimsJson = claimsJson,
                issuedAtEpochSeconds = claims["iat"]?.jsonPrimitive?.longOrNull,
                expiresAtEpochSeconds = claims["exp"]?.jsonPrimitive?.longOrNull,
                ocaUrl = render?.get("oca")?.jsonPrimitive?.contentOrNull,
                signatureValid = SdJwtVcSignatureResolver.isSignatureValid(credential.originalJwt),
            )
        }.getOrNull()
}
