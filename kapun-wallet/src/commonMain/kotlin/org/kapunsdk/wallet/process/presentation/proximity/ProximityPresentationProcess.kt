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

package org.kapunsdk.wallet.process.presentation.proximity

import kotlinx.serialization.json.Json
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.trust.TrustFrameworkController
import org.kapunsdk.trust.framework.ValidationInfo
import org.kapunsdk.trust.model.AgentInformation
import org.kapunsdk.trust.model.AgentType
import org.kapunsdk.trust.model.RootRecognition
import org.kapunsdk.trust.model.RpTrustEvaluation
import org.kapunsdk.trust.model.TrustMethod
import org.kapunsdk.util.Value
import org.kapunsdk.util.log.Logger
import org.kapunsdk.wallet.ApiException
import org.kapunsdk.wallet.credentials.ViewModelFactory
import org.kapunsdk.wallet.credentials.activity.ActivityRepository
import org.kapunsdk.wallet.credentials.credential.CredentialsRepository
import org.kapunsdk.wallet.credentials.identity.IdentityRepository
import org.kapunsdk.wallet.credentials.presentation.CredentialSelectionUiModel
import org.kapunsdk.wallet.credentials.presentation.LoA
import org.kapunsdk.wallet.credentials.presentation.PresentationUiModel
import org.kapunsdk.wallet.crypto.SigningProvider
import org.kapunsdk.wallet.extensions.asErrorState
import org.kapunsdk.wallet.extensions.pop
import org.kapunsdk.wallet.keyvalue.KeyValueEntry
import org.kapunsdk.wallet.keyvalue.KeyValueRepository
import org.kapunsdk.wallet.process.ProcessStep
import org.kapunsdk.wallet.process.legacy.presentation.PresentationWorkflow
import org.kapunsdk.wallet.process.presentation.CredentialSelectionMapper
import org.kapunsdk.wallet.process.presentation.PresentationProcess
import org.kapunsdk.wallet.process.presentation.PresentationProcessKt
import org.kapunsdk.wallet.process.presentation.selectCredentials

class ProximityPresentationProcess(
    private val signingProvider: SigningProvider,
    private val trustController: TrustFrameworkController,
    private val identityRepository: IdentityRepository,
    private val credentialsRepository: CredentialsRepository,
    private val activityRepository: ActivityRepository,
    private val keyValueRepository: KeyValueRepository,
    private val viewModelFactory: ViewModelFactory,
    private val json: Json,
) : PresentationProcess(trustController) {
    private lateinit var presentationProcess: PresentationProcessKt

    private companion object {
        private const val TAG = "ProximityPresentation"
    }

    suspend fun startPresentationProcess(engagementData: String): ProximityPresentationProcessStep =
        try {
            Logger(TAG).debug("Initializing proximity presentation")
            presentationProcess = PresentationProcessKt.initializeMdl(signingProvider)
            ProximityPresentationProcessStep.QrCodeEngagementReady(engagementData)
        } catch (e: ApiException) {
            val info = e.asErrorState()
            ProximityPresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            ProximityPresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown error",
                cause = e,
            )
        }

    suspend fun continueWithCredentialSelection(
        documentRequest: DocumentRequest,
        sessionTranscript: Value,
    ): ProximityPresentationProcessStep {
        try {
            presentationProcess.receiveDocumentRequest(documentRequest, sessionTranscript)
            val identities = getAllIdentities().mapNotNull { viewModelFactory.getIdentityUiModel(it) }
            val matches = presentationProcess.matchCredentials(credentialsRepository.getAllCredentials())
            val useCases = CredentialSelectionMapper(identities, credentialsRepository, viewModelFactory).map(matches)
            Logger(TAG).debug("credential matching done: matches=${matches.size}")
            return ProximityPresentationProcessStep.CredentialSelection(
                PresentationUiModel(
                    clientId = presentationProcess.getClientId(),
                    credentialUseCases = useCases,
                    purpose = "",
                    name = "",
                    loA = LoA.Low,
                    authorizationRequestForDiagnostics =
                        if (documentRequest is DocumentRequest.OpenId4Vp) {
                            presentationProcess.getAuthorizationRequestForDiagnostics()
                        } else {
                            null
                        },
                ),
                AgentInformation(
                    type = AgentType.VERIFIER,
                    domain = "Proximity",
                    displayName = "Proximity",
                    trustFrameworkId = null,
                    logoUri = null,
                    isTrusted = false,
                    isVerified = false,
                    rpTrust =
                        RpTrustEvaluation(
                            TrustMethod.PROXIMITY,
                            rootRecognition = RootRecognition.NOT_APPLICABLE,
                        ),
                ),
                validationInfo = if (useCases.isEmpty()) null else ValidationInfo(isValid = true),
            )
        } catch (e: ApiException) {
            val info = e.asErrorState()
            return ProximityPresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            return ProximityPresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown error",
                cause = e,
            )
        }
    }

    suspend fun continueWithSelectedCredential(
        credentialMapping: Map<String, CredentialSelectionUiModel>,
    ): ProcessStep {
        try {
            Logger(TAG).debug("credential selected: count=${credentialMapping.size}")
            val prompts = presentationProcess.selectCredentials(credentialMapping, json)
            return continueWithPinOrPassphrase(prompts.pin, prompts.passphrase)
        } catch (e: ApiException) {
            val info = e.asErrorState()
            return ProximityPresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            return ProximityPresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown error",
                cause = e,
            )
        }
    }

    suspend fun continueWithPinOrPassphrase(
        credentialsWithPin: MutableList<Map.Entry<String, CredentialSelectionUiModel>>,
        credentialsWithFrost: MutableList<Map.Entry<String, CredentialSelectionUiModel>>,
        viewModel: Map.Entry<String, CredentialSelectionUiModel>? = null,
        pin: String? = null,
        passphrase: String? = null,
    ): ProcessStep {
        if (viewModel != null && pin != null) {
            presentationProcess.putPin(viewModel.key, pin)
        }

        if (viewModel != null && passphrase != null) {
            presentationProcess.putPassphrase(viewModel.key, passphrase)
        }

        val c = credentialsWithPin.pop()
        if (c != null) {
            return ProximityPresentationProcessStep.EnterPin(
                c,
                credentialsWithPin,
                credentialsWithFrost,
            )
        } else {
            val d = credentialsWithFrost.pop()
            if (d != null) {
                val frostBlob = identityRepository.getById(d.value.credential.identityId)?.frostBlob
                // TODO: what happens if this is null?
                if (frostBlob != null) {
                    presentationProcess.putFrost(d.key, frostBlob)
                }
                return ProximityPresentationProcessStep.EnterPassphrase(d, credentialsWithFrost)
            } else {
                return finalize()
            }
        }
    }

    suspend fun finalize(): ProximityPresentationProcessStep {
        try {
            val email = keyValueRepository.getFor(KeyValueEntry.BACKUP_EMAIL_USED)
            Logger(TAG).debug("presentCredentials started")
            val result = presentationProcess.presentCredentials(email)
            Logger(TAG).debug("presentCredentials done: result=${result::class.simpleName}")
            when (result) {
                is PresentationWorkflow.ProximitySuccess -> {
                    for (used in presentationProcess.usedCredentials()) {
                        used.markUsedIfRefreshable(identityRepository, credentialsRepository, json)
                    }
                    return ProximityPresentationProcessStep.Success(result.token)
                }

                is PresentationWorkflow.Error -> {
                    return ProximityPresentationProcessStep.Error(
                        errorMessage = "Credential presentation error",
                        errorCode = result.code,
                        cause = result.error,
                    )
                }

                else -> {
                    return ProximityPresentationProcessStep.Error(
                        errorMessage = "Unknown credential presentation result",
                    )
                }
            }
        } catch (e: ApiException) {
            val info = e.asErrorState()
            return ProximityPresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            return ProximityPresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown error",
                cause = e,
            )
        }
    }

    private fun getAllIdentities() = identityRepository.getAll()
}
