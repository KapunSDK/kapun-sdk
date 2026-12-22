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

import org.kapunsdk.credentials.core.VerifiableCredential
import org.kapunsdk.credentials.models.metadata.KeyAssurance
import org.kapunsdk.dcql.ClaimsQuery
import org.kapunsdk.dcql.Credential
import org.kapunsdk.dcql.DcqlQuery
import org.kapunsdk.presentation.PresentableCredential
import org.kapunsdk.wallet.credentials.metadata.toKeyAssurance
import org.kapunsdk.wallet.credentials.presentation.LoA
import org.kapunsdk.wallet.extensions.decodeMetadata

typealias DocumentCandidates = List<VerifiableCredential>
typealias PresentableDocumentCandidates = List<PresentableCredential>
typealias PresentationUsecase = List<PresentableDocumentCandidates>

sealed interface CredentialSelection {
    fun flattenCredentials(): List<VerifiableCredential>

    fun filterForRequestedLoa(requestedLoA: LoA): CredentialSelection

    fun doesVerifiableCredentialMatchLoa(
        credential: VerifiableCredential,
        requestedLoA: LoA,
    ): Boolean =
        when (credential.decodeMetadata()?.keyMaterial?.toKeyAssurance()) {
            KeyAssurance.CloudHigh, KeyAssurance.EmergencyHigh -> true
            KeyAssurance.HardwareMedium -> requestedLoA == LoA.Low || requestedLoA == LoA.Medium
            KeyAssurance.SoftwareLow -> requestedLoA == LoA.Low
            null -> false
        }

    data class ProximityCredentialSelection(
        val presentableCredentials: List<PresentableDocumentCandidates>,
    ) : CredentialSelection {
        override fun flattenCredentials(): List<VerifiableCredential> =
            presentableCredentials.flatten().map { it.credential }

        override fun filterForRequestedLoa(requestedLoA: LoA): CredentialSelection = this
    }

    data class DcqlCredentialSelection(
        val dcqlQuery: DcqlQuery,
        val purpose: String?,
        val dcqlSetOptions: CredentialSetOptionsKt,
    ) : CredentialSelection {
        override fun filterForRequestedLoa(requestedLoA: LoA): CredentialSelection {
            val filtered =
                dcqlSetOptions.setOptions.map { option ->
                    option.map { query ->
                        val matches =
                            query.credentialOptions.filter {
                                doesVerifiableCredentialMatchLoa(it.selectedVerifiableCredential, requestedLoA)
                            }
                        query.copy(credentialOptions = matches)
                    }
                }
            return copy(dcqlSetOptions = dcqlSetOptions.copy(setOptions = filtered))
        }

        override fun flattenCredentials(): List<VerifiableCredential> =
            dcqlSetOptions.setOptions.flatten().flatMap { option ->
                option.credentialOptions.map { it.selectedVerifiableCredential }
            }
    }
}

data class CredentialSetOptionsKt(
    /** Alternative ways to satisfy a credential set. Each inner list requires all its queries. */
    val setOptions: List<List<SetOptionKt>>,
    val zkpOptions: ZkpOptions?,
) {
    internal fun hasCompleteOption(): Boolean =
        setOptions.any { option -> option.isNotEmpty() && option.all { it.credentialOptions.isNotEmpty() } }

    data class SetOptionKt(
        val queryId: String,
        val credentialOptions: List<DisclosureKt>,
    ) {
        data class DisclosureKt(
            val selectedCredential: Credential,
            val selectedVerifiableCredential: VerifiableCredential,
        )
    }
}

data class ZkpOptions(
    val equalityProofClaims: List<ClaimsQuery>,
)
