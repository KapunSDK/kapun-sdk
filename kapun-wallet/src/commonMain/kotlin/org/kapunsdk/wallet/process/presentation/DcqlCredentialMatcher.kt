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

import kotlinx.serialization.json.Json
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.credentials.models.credential.CredentialType
import org.kapunsdk.credentials.models.metadata.KeyMaterial
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.serializeCredential
import org.kapunsdk.wallet.credentials.presentation.DcqlMismatchInfo
import org.kapunsdk.wallet.extensions.decodeMetadata
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.formats.WalletProximityMatchRequest
import org.kapunsdk.wallet.formats.WalletProximityRequestedItem
import org.kapunsdk.wallet.process.presentation.CredentialSelection.DcqlCredentialSelection
import org.kapunsdk.wallet.process.presentation.CredentialSetOptionsKt.SetOptionKt
import org.kapunsdk.wallet.process.presentation.CredentialSetOptionsKt.SetOptionKt.DisclosureKt
import org.kapunsdk.credentials.core.VerifiableCredential
import org.kapunsdk.dcql.CredentialSetOption
import org.kapunsdk.dcql.DcqlQuery
import org.kapunsdk.dcql.parseCredential
import org.kapunsdk.dcql.selectParsedCredentialsWithInfo
import org.kapunsdk.presentation.PresentableCredential

internal fun CredentialModel.toVerifiableCredential(): VerifiableCredential =
    VerifiableCredential(id, identityId, name, Json.encodeToString(metadata), payload)

internal class DcqlMatchResult(
    val selections: List<DcqlCredentialSelection>,
    val diagnostics: DcqlMismatchInfo,
)

internal object DcqlCredentialMatcher {
    private class Candidate(
        val credential: VerifiableCredential,
    ) {
        private val metadata = credential.decodeMetadata()
        val type = metadata?.credentialType ?: CredentialType.Unknown
        val claimBound = metadata?.keyMaterial == KeyMaterial.Local.ClaimBased
    }

    fun match(
        query: DcqlQuery,
        credentials: DocumentCandidates,
    ): DcqlMatchResult {
        val registry = WalletCredentialFormatRegistry.active()
        val candidates = credentials.map(::Candidate)
        val identityMap = candidates.associate { it.credential.payload to (it.credential.identityId to it.type) }

        // Keep one credential per format in each issuance batch. Native results identify a credential
        // by its normalized payload. Preserve the first match if two credentials serialize identically.
        val byPayload = mutableMapOf<String, Candidate>()
        val parsed =
            candidates.distinctBy { it.credential.identityId to it.type }.mapNotNull { candidate ->
                val payload = registry.normalizePayload(candidate.type.name, candidate.credential.payload)
                byPayload.getOrPut(payload) { candidate }
                parseCredential(payload)
            }
        val result = selectParsedCredentialsWithInfo(query, parsed)
        val adjustment = registry.prioritizeCredentialSets(query, result.setOptions)
        val selections =
            mapOptions(
                query,
                adjustment?.setOptions ?: result.setOptions,
                adjustment?.equalityProofClaims?.let(::ZkpOptions),
                byPayload,
            )
        return DcqlMatchResult(selections, DcqlMismatchInfo(query, result.mismatches, identityMap))
    }

    private fun mapOptions(
        query: DcqlQuery,
        sets: List<CredentialSetOption>,
        zkp: ZkpOptions?,
        byPayload: Map<String, Candidate>,
    ): List<DcqlCredentialSelection> {
        val queries = query.credentials.orEmpty().associateBy { it.id }
        val selections = mutableListOf<DcqlCredentialSelection>()
        for (set in sets) {
            val alternatives =
                set.setOptions.map { option ->
                    option.sortedBy { it.options.size }.asReversed().map { item ->
                        val credentialQuery = queries[item.id] ?: return emptyList()
                        val disclosures =
                            item.options.map { selected ->
                                val candidate =
                                    byPayload[selected.credential.serializeCredential()] ?: return emptyList()
                                if (candidate.claimBound && credentialQuery.requireCryptographicHolderBinding == true) {
                                    return emptyList()
                                }
                                DisclosureKt(selected.credential, candidate.credential)
                            }
                        SetOptionKt(item.id, disclosures)
                    }
                }
            selections += DcqlCredentialSelection(query, set.purpose, CredentialSetOptionsKt(alternatives, zkp))
        }

        // Keep unsatisfied sets visible to the refresh and no-match flows.
        while (selections.size < query.credentialSets.orEmpty().size) {
            selections += DcqlCredentialSelection(query, null, CredentialSetOptionsKt(emptyList(), null))
        }
        return selections
    }
}

internal fun matchMdocCredentials(
    request: DocumentRequest.Mdl,
    credentials: List<CredentialModel>,
): CredentialSelection.ProximityCredentialSelection {
    val registry = WalletCredentialFormatRegistry.active()
    val candidates =
        request.documents.map { document ->
            val matchRequest =
                WalletProximityMatchRequest(
                    document.documentType,
                    document.requestedDocumentItems.map {
                        WalletProximityRequestedItem(it.namespace, it.elementIdentifier)
                    },
                )
            credentials.mapNotNull { credential ->
                val match =
                    registry.matchProximity(credential.credentialType.name, credential.payload, matchRequest)
                        ?: return@mapNotNull null
                PresentableCredential(credential.toVerifiableCredential(), "", match.values, "")
            }
        }
    return CredentialSelection.ProximityCredentialSelection(candidates)
}
