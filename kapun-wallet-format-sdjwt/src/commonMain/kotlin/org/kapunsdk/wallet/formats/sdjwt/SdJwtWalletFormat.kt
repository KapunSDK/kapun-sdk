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

package org.kapunsdk.wallet.formats.sdjwt

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.kapunsdk.SdJwtParser
import org.kapunsdk.credentials.SdJwt
import org.kapunsdk.credentials.toJson
import org.kapunsdk.getVpToken
import org.kapunsdk.trustedAuthority.AkiAuthorityMatcher
import org.kapunsdk.trustedAuthority.DidAuthorityMatcher
import org.kapunsdk.util.log.RustToKotlinLogSink
import org.kapunsdk.wallet.credentials.format.sdjwt.getRenderMetadata
import org.kapunsdk.wallet.formats.WalletCredentialFormatInspection
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletCredentialPresentationOutput
import uniffi.kapun_dcql_rust.registerMatcher
import uniffi.kapun_dcql_sdjwt_rust.LogSink
import uniffi.kapun_dcql_sdjwt_rust.registerLogSink
import uniffi.kapun_util_rust.LogPriority

/** Installs SD-JWT's DCQL parser into the shared DCQL runtime. */
object SdJwtWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "sd-jwt"
    override val metadataFormatIds: List<String> = listOf("SdJwt")
    override val protocolFormatIds: List<String> = listOf("dc+sd-jwt", "vc+sd-jwt")

    override fun register() {
        SdJwtParser.register()
        registerMatcher(AkiAuthorityMatcher)
        registerMatcher(DidAuthorityMatcher)
        registerLogSink(SdJwtRustLogSink)
    }

    override fun createPresentations(
        credentials: List<WalletCredentialPresentationInput>,
        context: WalletCredentialPresentationContext,
    ): List<WalletCredentialPresentationOutput> =
        credentials.map { input ->
            val token =
                SdJwt
                    .parse(input.payload)
                    .getVpToken(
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
            val credential = SdJwt.parse(payload)
            val metadata = credential.getMetadata()
            WalletCredentialFormatInspection(
                documentType = metadata.vct,
                claimsJson = credential.toJson(),
                issuedAtEpochSeconds = metadata.issuedAt,
                expiresAtEpochSeconds = metadata.expiresAt,
                ocaUrl = credential.getRenderMetadata()?.render?.oca,
                signatureValid = credential.isSignatureValid(),
            )
        }.getOrNull()

    override fun resolveMetadataFormatId(
        protocolFormatId: String?,
        payload: String,
    ): String? {
        val inspection = inspect(payload) ?: return null
        val hasW3cContext =
            inspection.claimsJson
                ?.let { runCatching { Json.parseToJsonElement(it).jsonObject.containsKey("@context") }.getOrNull() }
                ?: false
        return if (hasW3cContext) null else metadataFormatIds.firstOrNull()
    }
}

private object SdJwtRustLogSink : LogSink {
    override fun log(
        priority: LogPriority,
        tag: String,
        message: String,
    ): Boolean = RustToKotlinLogSink.log(priority, tag, message)
}
