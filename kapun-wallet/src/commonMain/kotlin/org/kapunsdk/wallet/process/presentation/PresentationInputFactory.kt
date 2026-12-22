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

import org.kapunsdk.credentials.core.SignatureCreator
import org.kapunsdk.credentials.models.credential.CredentialMetadata
import org.kapunsdk.credentials.models.metadata.KeyMaterial
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.wallet.NativeSigner
import org.kapunsdk.wallet.crypto.SigningProvider
import org.kapunsdk.wallet.extensions.decodeMetadata
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletProximityPresentationInput

internal class PresentationInputFactory(
    private val signingProvider: SigningProvider,
    private val email: String?,
) {
    fun forMdoc(selections: Collection<SelectedCredential>): List<WalletProximityPresentationInput> =
        selections.map { selected ->
            val credential = requireNotNull(selected.credential) { "Invalid verifiable credential" }
            val metadata = requireNotNull(credential.decodeMetadata()) { "Failed to decode credential metadata" }
            val signer = requireNotNull(signerFor(selected, metadata)) { "No access to secure hardware" }
            WalletProximityPresentationInput(credential.payload, signer.asCredentialSignatureCreator())
        }

    fun forOid4Vp(
        request: PresentationRequest,
        selections: Map<String, SelectedCredential>,
    ): List<WalletCredentialPresentationInput> {
        val query = requireNotNull(request.dcqlQuery) { "No supported DCQL credential query found" }
        val queries = query.credentials.orEmpty().associateBy { it.id }
        return selections.map { (queryId, selected) ->
            val credentialQuery = requireNotNull(queries[queryId]) { "CredentialQuery not found" }
            val credential = requireNotNull(selected.credential) { "Invalid verifiable credential" }
            val metadata = requireNotNull(credential.decodeMetadata()) { "Failed to decode credential metadata" }
            val signer = signerFor(selected, metadata)
            require(signer != null || metadata.keyMaterial is KeyMaterial.Local.ClaimBased) {
                "No access to secure hardware"
            }
            WalletCredentialPresentationInput(
                queryId = queryId,
                metadataFormatId = metadata.credentialType.name,
                payload = credential.payload,
                query = credentialQuery,
                transactionData = request.transactionData?.getForCredential(queryId)?.map { it.first },
                signer = signer?.asCredentialSignatureCreator(),
                signerPublicKey = signer?.publicKey(),
            )
        }
    }

    private fun signerFor(
        selected: SelectedCredential,
        metadata: CredentialMetadata,
    ): NativeSigner? =
        signingProvider.getNativeSigner(
            keyMaterial = metadata.keyMaterial,
            pin = selected.pin,
            frostBlob = selected.frostBlob,
            passphrase = selected.passphrase,
            email = email,
        )
}

private fun NativeSigner.asCredentialSignatureCreator(): SignatureCreator =
    object : SignatureCreator {
        override fun alg(): String = this@asCredentialSignatureCreator.alg()

        override fun sign(bytes: ByteArray): ByteArray = this@asCredentialSignatureCreator.signBytes(bytes)
    }
