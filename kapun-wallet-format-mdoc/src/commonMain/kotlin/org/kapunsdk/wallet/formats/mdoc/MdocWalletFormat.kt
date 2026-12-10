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

package org.kapunsdk.wallet.formats.mdoc

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.kapunsdk.MdocParser
import org.kapunsdk.credentials.Mdoc
import org.kapunsdk.credentials.get
import org.kapunsdk.getVpToken
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.util.extensions.printableString
import org.kapunsdk.wallet.formats.WalletCredentialFormatInspection
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletCredentialPresentationOutput
import org.kapunsdk.wallet.formats.WalletProximityMatch
import org.kapunsdk.wallet.formats.WalletProximityMatchRequest
import org.kapunsdk.wallet.formats.WalletProximityPresentationInput
import uniffi.kapun_dcql_mdoc_rust.mdocAsJsonRepresentation
import uniffi.kapun_util_rust.Value

/** Installs mdoc's DCQL parser into the shared DCQL runtime. */
object MdocWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "mso_mdoc"
    override val metadataFormatIds: List<String> = listOf("Mdoc")
    override val protocolFormatIds: List<String> = listOf("mso_mdoc")

    override fun register() = MdocParser.register()

    override fun createPresentations(
        credentials: List<WalletCredentialPresentationInput>,
        context: WalletCredentialPresentationContext,
    ): List<WalletCredentialPresentationOutput> =
        credentials.map { input ->
            val responseUri = context.responseUri ?: error("mDoc presentation requires a response URI")
            val signer = input.signer ?: error("mDoc presentation requires a signer")
            val token =
                Mdoc
                    .parse(input.payload)
                    .getVpToken(
                        input.query,
                        clientId = context.audience,
                        responseUri = responseUri,
                        nonce = context.nonce,
                        jwkThumbprint = context.jwkThumbprint,
                        signer = signer,
                    ).getOrThrow()
            WalletCredentialPresentationOutput(input.query.id, token)
        }

    override fun matchProximity(
        payload: String,
        request: WalletProximityMatchRequest,
    ): WalletProximityMatch? =
        runCatching {
            val mdoc = Mdoc.parse(payload)
            if (mdoc.doctype() != request.documentType) return null
            val values =
                request.requestedItems.associate { item ->
                    val value = mdoc.mdoc.namespaceMap[item.namespace][item.elementIdentifier]
                    if (value == Value.Null) return null
                    "/${item.namespace}/${item.elementIdentifier}" to
                        (value.asString() ?: value.printableString())
                }
            WalletProximityMatch(values)
        }.getOrNull()

    override fun createProximityPresentation(
        request: org.kapunsdk.proximity.documents.DocumentRequest.Mdl,
        sessionTranscript: Value,
        credentials: List<WalletProximityPresentationInput>,
    ): ByteArray =
        Mdoc.mdlPresentation(
            request,
            sessionTranscript,
            credentials.map { it.signer },
            credentials.map { Mdoc.parse(it.payload) },
        ) ?: error("Could not create mdoc proximity presentation")

    override fun inspect(payload: String): WalletCredentialFormatInspection? =
        runCatching {
            val claimsJson = mdocAsJsonRepresentation(payload)
            val claims = claimsJson?.let { Json.parseToJsonElement(it).jsonObject }
            WalletCredentialFormatInspection(
                documentType = Mdoc.parse(payload).doctype(),
                claimsJson = claimsJson,
                issuedAtEpochSeconds = claims?.get("iat")?.jsonPrimitive?.longOrNull,
                expiresAtEpochSeconds = claims?.get("exp")?.jsonPrimitive?.longOrNull,
            )
        }.getOrNull()
}
