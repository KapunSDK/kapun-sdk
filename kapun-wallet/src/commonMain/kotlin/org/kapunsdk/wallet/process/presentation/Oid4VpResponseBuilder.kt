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

package org.kapunsdk.wallet.process.presentation

import org.kapunsdk.credentials.JwkThumbprint
import org.kapunsdk.credentials.core.generateNonce
import org.kapunsdk.util.Value
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.wallet.encryptVpTokenResponse
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput

internal class Oid4VpResponseBuilder(
    private val context: PresentationContext.Oid4Vp,
) {
    private val request = context.request
    private val remote = context as? PresentationContext.Remote

    // Proximity sends a plain response inside the encrypted session.
    private val encryptResponse =
        remote != null && (request.responseMode == "direct_post.jwt" || request.responseMode == "dc_api.jwt")

    fun build(inputs: List<WalletCredentialPresentationInput>): Value {
        val presentations = WalletCredentialFormatRegistry.active().createPresentations(inputs, signingContext())
        val byQuery = presentations.associateBy { it.queryId }
        val vpToken =
            Value.Object(
                inputs.associate { input ->
                    val token =
                        checkNotNull(byQuery[input.queryId]?.token) {
                            "Format provider returned no token for ${input.queryId}"
                        }
                    val value = Value.String(token)
                    input.queryId to if (remote?.useLegacyVpToken == true) value else Value.Array(listOf(value))
                },
            )
        if (encryptResponse) {
            val encrypted =
                encryptVpTokenResponse(
                    vpToken,
                    generateNonce(32UL),
                    request.parsed.nonce.encodeToByteArray(),
                    request.state,
                    request.clientMetadata,
                )
            return Value.Object(mapOf("response" to Value.String(encrypted)))
        }
        return Value.Object(
            buildMap {
                put("vp_token", vpToken)
                request.state?.let { put("state", Value.String(it)) }
            },
        )
    }

    private fun signingContext(): WalletCredentialPresentationContext {
        val parsed = request.parsed
        return WalletCredentialPresentationContext(
            audience = audience(),
            nonce = parsed.nonce,
            responseUri = request.responseUri,
            responseMode = request.responseMode,
            transactionDataSpecVersion = parsed.transactionData?.specVersion(),
            jwkThumbprint = if (encryptResponse) encryptionKeyThumbprint() else null,
            zkpIssuerPublicKey = parsed.zkp?.issuerPk,
            zkpIssuerId = parsed.zkp?.issuerId,
            zkpIssuerKeyId = parsed.zkp?.issuerKeyId,
            deviceBindingType = remote?.zkpDeviceBindingType ?: "SIGMA",
        )
    }

    private fun audience(): String {
        if (context is PresentationContext.ProximityOid4Vp && request.isDcApi) {
            val origin = requireNotNull(context.origin) { "Missing origin for proximity DC API response" }
            return "origin:$origin"
        }
        return request.raw["client_id"].asString() ?: context.origin ?: request.parsed.clientId
    }

    private fun encryptionKeyThumbprint(): ByteArray {
        val keys = request.clientMetadata["jwks"]["keys"]
        val key = requireNotNull(JwkThumbprint.getEncryptionKey(keys)) { "Encryption key not found" }
        return requireNotNull(JwkThumbprint.thumbprint(key)) { "Failed to create jwk thumbprint" }
    }
}
