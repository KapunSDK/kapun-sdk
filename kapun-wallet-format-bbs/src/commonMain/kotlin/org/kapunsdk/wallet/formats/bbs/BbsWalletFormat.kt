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

package org.kapunsdk.wallet.formats.bbs

import kotlinx.serialization.json.Json
import org.kapunsdk.BbsParser
import org.kapunsdk.bbsCombinedClaimBasedProof
import org.kapunsdk.credentials.Bbs
import org.kapunsdk.getVpToken
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.wallet.formats.WalletCredentialFormatInspection
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletCredentialPresentationOutput
import org.kapunsdk.wallet.formats.WalletCredentialSelectionAdjustment
import uniffi.kapun_crypto_rust.sha256Rs
import uniffi.kapun_dcql_bbs_rust.DeviceBindingType
import uniffi.kapun_dcql_rust.CredentialSetOption
import uniffi.kapun_dcql_rust.DcqlQuery

/** Installs BBS's DCQL parser into the shared DCQL runtime. */
object BbsWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "bbs-termwise"
    override val metadataFormatIds: List<String> = listOf("BbsTermwise")
    override val protocolFormatIds: List<String> = listOf("zkp_vc")
    override val maxIssuanceBatchSize: UInt = 1u

    override fun register() = BbsParser.register()

    override fun prioritizeCredentialSets(
        query: DcqlQuery,
        setOptions: List<CredentialSetOption>,
    ): WalletCredentialSelectionAdjustment? {
        if (setOptions.size != 2) return null

        val (first, second) = setOptions
        val firstQuery =
            query.credentials?.firstOrNull { credentialQuery ->
                credentialQuery.format == formatId &&
                    first.setOptions.flatten().any { it.id == credentialQuery.id }
            } ?: return null
        val secondQuery =
            query.credentials?.firstOrNull { credentialQuery ->
                credentialQuery.format == formatId &&
                    second.setOptions.flatten().any { it.id == credentialQuery.id }
            } ?: return null

        val overlappingClaims =
            firstQuery.claims
                ?.filter { firstClaim ->
                    secondQuery.claims?.any { secondClaim -> firstClaim.path == secondClaim.path } == true
                }.orEmpty()
        if (overlappingClaims.isEmpty()) return null

        val bindingRequirements =
            firstQuery.requireCryptographicHolderBinding to secondQuery.requireCryptographicHolderBinding
        if (bindingRequirements != (true to false) && bindingRequirements != (false to true)) return null

        val firstOption = first.setOptions.flatten().firstOrNull { it.id == firstQuery.id } ?: return null
        val secondOption = second.setOptions.flatten().firstOrNull { it.id == secondQuery.id } ?: return null
        return WalletCredentialSelectionAdjustment(
            setOptions =
                listOf(
                    CredentialSetOption(first.purpose, listOf(listOf(firstOption))),
                    CredentialSetOption(second.purpose, listOf(listOf(secondOption))),
                ),
            equalityProofClaims = overlappingClaims,
        )
    }

    override fun createPresentations(
        credentials: List<WalletCredentialPresentationInput>,
        context: WalletCredentialPresentationContext,
    ): List<WalletCredentialPresentationOutput> {
        val issuerPk = context.zkpIssuerPublicKey ?: error("Missing BBS issuer public key")
        val issuerId = context.zkpIssuerId ?: error("Missing BBS issuer ID")
        val issuerKeyId = context.zkpIssuerKeyId ?: error("Missing BBS issuer key ID")
        val deviceBindingType =
            when (context.deviceBindingType.lowercase()) {
                "native" -> DeviceBindingType.NATIVE
                else -> DeviceBindingType.SIGMA
            }

        if (credentials.size == 2) {
            val bound =
                credentials.singleOrNull { it.query.requireCryptographicHolderBinding == true }
                    ?: error("Combined BBS presentation requires one holder-bound query")
            val other = credentials.single { it !== bound }
            val signer = bound.signer ?: error("Combined BBS presentation requires a signer")
            val message = context.nonce.encodeToByteArray()
            val token =
                bbsCombinedClaimBasedProof(
                    vc1 = Bbs.parse(bound.payload),
                    q1 = bound.query,
                    deviceBindingPk = bound.signerPublicKey ?: error("BBS signer has no public key"),
                    message = sha256Rs(message),
                    messageSignature = signer.sign(message),
                    clientId = context.audience,
                    nonce = context.nonce,
                    deviceBindingType = deviceBindingType,
                    vc2 = Bbs.parse(other.payload),
                    q2 = other.query,
                    issuerPk = issuerPk,
                    issuerId = issuerId,
                    issuerKeyId = issuerKeyId,
                ).getOrThrow()
            return credentials.map { WalletCredentialPresentationOutput(it.query.id, token) }
        }

        return credentials.map { input ->
            val signer = input.signer
            val message = context.nonce.encodeToByteArray()
            val token =
                Bbs
                    .parse(input.payload)
                    .getVpToken(
                        input.query,
                        issuerPk = issuerPk,
                        issuerId = issuerId,
                        issuerKeyId = issuerKeyId,
                        deviceBindingPk = input.signerPublicKey,
                        message = sha256Rs(message),
                        messageSignature = signer?.sign(message),
                        clientId = context.audience,
                        nonce = context.nonce,
                        deviceBindingType = deviceBindingType,
                    ).getOrThrow()
            WalletCredentialPresentationOutput(input.query.id, token)
        }
    }

    override fun inspect(payload: String): WalletCredentialFormatInspection? =
        runCatching {
            val body = Bbs.parse(payload).body()
            WalletCredentialFormatInspection(
                documentType = body["@id"].asString(),
                claimsJson = Json.encodeToString(body),
                ocaUrl = body["http://schema.org/ocaUrl"].asString(),
            )
        }.getOrNull()
}
