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

import org.kapunsdk.toReadableString
import org.kapunsdk.wallet.credentials.ViewModelFactory
import org.kapunsdk.wallet.credentials.credential.CredentialsRepository
import org.kapunsdk.wallet.credentials.identity.IdentityUiModel
import org.kapunsdk.wallet.credentials.presentation.CredentialSelectionUiModel
import org.kapunsdk.wallet.credentials.presentation.CredentialSetOptionUiModel
import org.kapunsdk.wallet.credentials.presentation.CredentialUseCaseUiModel
import org.kapunsdk.wallet.credentials.presentation.ZkpUiModel
import org.kapunsdk.wallet.process.presentation.CredentialSelection.DcqlCredentialSelection
import org.kapunsdk.wallet.process.presentation.CredentialSelection.ProximityCredentialSelection

internal class CredentialSelectionMapper(
    identities: List<IdentityUiModel>,
    private val credentials: CredentialsRepository,
    private val viewModels: ViewModelFactory,
) {
    private val identityByCredential =
        identities
            .filterIsInstance<IdentityUiModel.IdentityUiCredentialModel>()
            .flatMap { identity -> identity.credentials.map { it.id to identity } }
            .toMap()

    fun map(matches: List<CredentialSelection>): List<CredentialUseCaseUiModel> =
        matches.map { match ->
            when (match) {
                is ProximityCredentialSelection -> mapMdoc(match)
                is DcqlCredentialSelection -> mapDcql(match) ?: return emptyList()
            }
        }

    private fun mapMdoc(match: ProximityCredentialSelection): CredentialUseCaseUiModel {
        val options =
            match.presentableCredentials.withIndex().associate { (index, candidates) ->
                "document:$index" to
                    candidates.mapNotNull { candidate ->
                        val id = candidate.credential.id
                        val identity = identityByCredential[id] ?: return@mapNotNull null
                        val ocaBundleUrl = credentials.getById(id)?.fk_oca_bundle_url
                        viewModels.getPresentableCredentialUiModel(candidate, identity, ocaBundleUrl)
                    }
            }
        return CredentialUseCaseUiModel(null, options, match)
    }

    private fun mapDcql(match: DcqlCredentialSelection): CredentialUseCaseUiModel? {
        val queries =
            match.dcqlQuery.credentials
                .orEmpty()
                .associateBy { it.id }
        val zkp = match.dcqlSetOptions.zkpOptions
        val options =
            match.dcqlSetOptions.setOptions.map { option ->
                val byQuery = linkedMapOf<String, List<CredentialSelectionUiModel>>()
                for (item in option.sortedByDescending { it.credentialOptions.size }) {
                    val query = queries[item.queryId] ?: return null
                    byQuery[item.queryId] =
                        item.credentialOptions.mapNotNull { disclosure ->
                            val credential = disclosure.selectedVerifiableCredential
                            val identity = identityByCredential[credential.id] ?: return@mapNotNull null
                            viewModels.getPresentableCredentialUiModelFromDcql(
                                item.queryId,
                                query,
                                credential,
                                disclosure.selectedCredential,
                                identity,
                                credentials.getById(credential.id)?.fk_oca_bundle_url,
                                zkp,
                            )
                        }
                }
                CredentialSetOptionUiModel(byQuery)
            }

        // Expose only complete alternatives for selection. Retain the first incomplete option
        // for the UI to explain missing credentials when there is no complete alternative.
        val complete =
            options.filter { option ->
                option.credentials.isNotEmpty() && option.credentials.values.all { it.isNotEmpty() }
            }
        val displayed = complete.firstOrNull() ?: options.firstOrNull() ?: return null
        return CredentialUseCaseUiModel(
            purpose = match.purpose,
            credentials = displayed.credentials,
            credentialSelection = match,
            zkpInfo =
                zkp?.let {
                    ZkpUiModel(
                        equalityProofs =
                            it.equalityProofClaims.map { claim ->
                                claim.path.joinToString("/") { path -> path.toReadableString() }
                            },
                    )
                },
            credentialSetOptions = complete,
        )
    }
}
