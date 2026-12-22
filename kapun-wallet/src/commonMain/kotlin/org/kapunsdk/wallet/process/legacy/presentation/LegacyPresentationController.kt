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

package org.kapunsdk.wallet.process.legacy.presentation

import io.ktor.client.HttpClient
import io.ktor.http.Url
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.json.Json
import org.kapunsdk.proximity.ProximityProtocol
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.proximity.wallet.ProximityWallet
import org.kapunsdk.proximity.wallet.ProximityWalletState
import org.kapunsdk.trust.framework.swiss.SWISS_TRUST_FRAMEWORK_ID
import org.kapunsdk.trust.framework.swiss.model.TrustData
import org.kapunsdk.util.log.Logger
import org.kapunsdk.wallet.AgentInfo
import org.kapunsdk.wallet.ApiException
import org.kapunsdk.wallet.credentials.ViewModelFactory
import org.kapunsdk.wallet.credentials.activity.ActivityRepository
import org.kapunsdk.wallet.credentials.credential.CredentialStore
import org.kapunsdk.wallet.credentials.credential.CredentialsRepository
import org.kapunsdk.wallet.credentials.identity.IdentityRepository
import org.kapunsdk.wallet.credentials.presentation.CredentialSelectionUiModel
import org.kapunsdk.wallet.credentials.presentation.PresentationUiModel
import org.kapunsdk.wallet.credentials.presentation.getRequestedLoa
import org.kapunsdk.wallet.crypto.SigningProvider
import org.kapunsdk.wallet.extensions.asErrorState
import org.kapunsdk.wallet.extensions.pop
import org.kapunsdk.wallet.keyvalue.KeyValueEntry
import org.kapunsdk.wallet.keyvalue.KeyValueRepository
import org.kapunsdk.wallet.process.presentation.CredentialSelectionMapper
import org.kapunsdk.wallet.process.presentation.PresentationProcessKt
import org.kapunsdk.wallet.process.presentation.selectCredentials
import org.koin.dsl.module

@Deprecated(
    "Use PresentationController for remote presentation. Will be removed once Proximity is migrated to the new ProcessStep pipeline",
)
class LegacyPresentationController private constructor(
    private val credentialsRepository: CredentialsRepository,
    private val identityRepository: IdentityRepository,
    private val activityRepository: ActivityRepository,
    private val client: HttpClient,
    private val credentialStore: CredentialStore,
    private val signingProvider: SigningProvider,
    private val viewModelFactory: ViewModelFactory,
    private val keyValueRepository: KeyValueRepository,
    private val json: Json,
    private val scope: CoroutineScope,
) {
    companion object {
        val koinModule =
            module {
                factory { (scope: CoroutineScope) ->
                    LegacyPresentationController(
                        get(),
                        get(),
                        get(),
                        get(),
                        get(),
                        get(),
                        get(),
                        get(),
                        get(),
                        scope,
                    )
                }
            }
    }

    private val stateMutable = MutableStateFlow<PresentationWorkflow>(initialState())
    val state = stateMutable.asStateFlow()

    private var proximityWallet: ProximityWallet? = null

    private fun initialState() = PresentationWorkflow.Idle

    private val asyncJobs = mutableMapOf<String, Job>()

    private fun launchSingleJob(
        label: String,
        block: suspend () -> Unit,
    ) {
        asyncJobs[label]?.cancel()
        asyncJobs[label] =
            scope.launch(Dispatchers.IO) {
                block()
            }
    }

    fun resetState() {
        asyncJobs.values.forEach { it.cancel() }
        stateMutable.update { initialState() }

        proximityWallet?.disconnect()
        proximityWallet = null
    }

    fun startProximityPresentationWithQrCode(
        qrCodeData: String,
        // TODO: UBAF use booleans to decide the presentation flow
        trustedConnectionAlwaysAsk: Boolean,
        untrustedConnectionAlwaysAsk: Boolean,
    ) {
        stateMutable.update { PresentationWorkflow.Loading(state.value) }

        launchSingleJob(::startProximityPresentationWithQrCode.name) {
            try {
                val parameters = Url(qrCodeData).parameters
                val verifierName = requireNotNull(parameters["name"])
                val publicKey = requireNotNull(parameters["key"])
                val serviceUuid = requireNotNull(parameters["uuid"])

                proximityWallet = ProximityWallet.create(ProximityProtocol.OPENID4VP, scope, serviceUuid)

                proximityWallet?.startEngagement(verifierName)

                val trustData =
                    TrustData.Verification(
                        baseUrl = verifierName,
                        identity = null,
                        identityJwt = null,
                        verification = null,
                        verificationJwt = null,
                        isTrusted = false,
                        isVerified = false,
                    )
                proximityWallet?.let { collectProximityWalletState(it, trustData) }
            } catch (e: ApiException) {
                stateMutable.update {
                    val innerError = e.asErrorState()
                    PresentationWorkflow.Error(innerError.code, e)
                }
            } catch (e: Exception) {
                stateMutable.update {
                    PresentationWorkflow.Error(
                        e.message ?: e::class.simpleName ?: "Internal Error",
                        retry = ::resetState,
                    )
                }
            }
        }
    }

    private fun collectProximityWalletState(
        wallet: ProximityWallet,
        trustData: TrustData.Verification,
    ) {
        launchSingleJob(::collectProximityWalletState.name) {
            wallet.events.collect { processEvent ->
                if (proximityWallet !== wallet || processEvent.processId != wallet.processId) return@collect
                val state = processEvent.state
                when (state) {
                    is ProximityWalletState.Initial -> {
                        stateMutable.update { PresentationWorkflow.Idle }
                    }

                    is ProximityWalletState.ReadyForEngagement -> {
                        TODO("Not yet supported")
                    }

                    is ProximityWalletState.Connecting -> {
                        stateMutable.update { PresentationWorkflow.Loading(stateMutable.value) }
                    }

                    is ProximityWalletState.Connected -> {
                        stateMutable.update { PresentationWorkflow.Loading(stateMutable.value) }
                    }

                    is ProximityWalletState.RequestingDocuments -> {
                        when (val request = state.request) {
                            is DocumentRequest.Mdl -> {
                                TODO("Not yet supported")
                            }

                            is DocumentRequest.OpenId4Vp -> {
                                continueProximityWithCredentialSelection(
                                    trustData,
                                    request.parJwt,
                                )
                            }
                        }
                    }

                    is ProximityWalletState.SubmittingDocuments -> {
                        stateMutable.update { PresentationWorkflow.Loading(stateMutable.value) }
                    }

                    is ProximityWalletState.PresentationCompleted -> {
                        stateMutable.update { PresentationWorkflow.Success("Successfully presented credential") }
                    }

                    is ProximityWalletState.Disconnected -> {
                        proximityWallet = null
                        resetState()
                    }

                    is ProximityWalletState.Error -> {
                        stateMutable.update {
                            PresentationWorkflow.Error(
                                state.error.message,
                                retry = ::resetState,
                            )
                        }
                    }
                }
            }
        }
    }

    private fun continueProximityWithCredentialSelection(
        trustData: TrustData.Verification,
        parJwt: String,
    ) {
        stateMutable.update { PresentationWorkflow.Loading(stateMutable.value) }

        launchSingleJob(::continueProximityWithCredentialSelection.name) {
            try {
                val process = PresentationProcessKt.initializeProximity(parJwt, client, signingProvider)
                val agentInfo = process.getAgentInfo()

                continueWithCredentialSelection(trustData, process, agentInfo)
            } catch (e: ApiException) {
                stateMutable.update {
                    val innerError = e.asErrorState()
                    PresentationWorkflow.Error(innerError.code, e)
                }
            } catch (e: Exception) {
                stateMutable.update {
                    PresentationWorkflow.Error(
                        e.message ?: e::class.simpleName ?: "Internal Error",
                        retry = ::resetState,
                    )
                }
            }
        }
    }

    private fun continueWithCredentialSelection(
        trustData: TrustData.Verification,
        process: PresentationProcessKt,
        agentInfo: AgentInfo,
    ) {
        stateMutable.update {
            PresentationWorkflow.Loading(stateMutable.value)
        }

        launchSingleJob(::continueWithCredentialSelection.name) {
            try {
                val allIdentities = getAllIdentities().mapNotNull { viewModelFactory.getIdentityUiModel(it) }
                val requestedLoA = agentInfo.getRequestedLoa()
                val matches =
                    process
                        .matchDcql(credentialStore.getAllWhere(false))
                        .map { it.filterForRequestedLoa(requestedLoA) }
                val credentialUseCaseList =
                    CredentialSelectionMapper(allIdentities, credentialsRepository, viewModelFactory).map(matches)
                if (credentialUseCaseList.isEmpty()) {
                    stateMutable.update { PresentationWorkflow.NoMatchingCredential }
                } else {
                    val viewmodel =
                        PresentationUiModel(
                            process.getClientId(),
                            credentialUseCaseList,
                            "",
                            "",
                            requestedLoA,
                            process.getAuthorizationRequestForDiagnostics(),
                        )

                    stateMutable.update {
                        PresentationWorkflow.CredentialSelection(
                            trustData,
                            process,
                            viewmodel,
                            proximityWallet != null,
                            ::continueWithSelectedCredential,
                        )
                    }
                }
            } catch (e: ApiException) {
                stateMutable.update {
                    val innerError = e.asErrorState()
                    PresentationWorkflow.Error(innerError.code, e)
                }
            } catch (e: Exception) {
                stateMutable.update {
                    PresentationWorkflow.Error(
                        e.message ?: e::class.simpleName ?: "Internal Error",
                        retry = ::resetState,
                    )
                }
            }
        }
    }

    private fun continueWithPinOrPassphrase(
        trustData: TrustData.Verification,
        process: PresentationProcessKt,
        credentialsWithPin: MutableList<Map.Entry<String, CredentialSelectionUiModel>>,
        credentialsWithFrost: MutableList<Map.Entry<String, CredentialSelectionUiModel>>,
    ) {
        val c = credentialsWithPin.pop()
        if (c != null) {
            stateMutable.update {
                PresentationWorkflow.EnterPin(
                    trustData,
                    process,
                    c,
                    credentialsWithPin,
                    credentialsWithFrost,
                    ::continueWithPinOrPassphrase,
                )
            }
        } else {
            val d = credentialsWithFrost.pop()
            if (d != null) {
                val frostBlob = identityRepository.getById(d.value.credential.identityId)?.frostBlob
                // TODO: what happens if this is null?
                if (frostBlob != null) {
                    process.putFrost(d.key, frostBlob)
                }
                stateMutable.update {
                    PresentationWorkflow.EnterPassphrase(
                        trustData,
                        process,
                        d,
                        credentialsWithFrost,
                        ::continueWithPinOrPassphrase,
                    )
                }
            } else {
                finalizeWithSelectedCredential(trustData, process)
            }
        }
    }

    private fun continueWithSelectedCredential(
        trustData: TrustData.Verification,
        process: PresentationProcessKt,
        credentialMapping: HashMap<String, CredentialSelectionUiModel>,
    ) {
        stateMutable.update { PresentationWorkflow.Loading(state.value) }

        try {
            val prompts = process.selectCredentials(credentialMapping, json)
            continueWithPinOrPassphrase(trustData, process, prompts.pin, prompts.passphrase)
        } catch (e: ApiException) {
            stateMutable.update {
                val innerError = e.asErrorState()
                PresentationWorkflow.Error(innerError.code, e)
            }
        } catch (e: Exception) {
            stateMutable.update {
                PresentationWorkflow.Error(e.message ?: e::class.simpleName ?: "Internal Error", retry = ::resetState)
            }
        }
    }

    private fun finalizeWithSelectedCredential(
        trustData: TrustData.Verification,
        process: PresentationProcessKt,
    ) {
        stateMutable.update {
            PresentationWorkflow.Loading(stateMutable.value)
        }

        launchSingleJob(::finalizeWithSelectedCredential.name) {
            try {
                val email = keyValueRepository.getFor(KeyValueEntry.BACKUP_EMAIL_USED)
                val result = process.presentCredentials(email)
                if (result is PresentationWorkflow.Success) {
                    for (used in process.usedCredentials()) {
                        used.markUsedIfRefreshable(identityRepository, credentialsRepository, json)
                        val cred = used.credential
                        activityRepository.insertVerification(
                            used.content ?: "{}",
                            trustData.identityJwt,
                            trustData.verificationJwt,
                            trustData.isVerified,
                            trustData.isTrusted,
                            cred.identityId,
                            cred.id,
                            SWISS_TRUST_FRAMEWORK_ID,
                        )
                    }
                }
                stateMutable.update { result }
            } catch (e: ApiException) {
                stateMutable.update {
                    val innerError = e.asErrorState()
                    PresentationWorkflow.Error(innerError.code, e)
                }
            } catch (e: Exception) {
                Logger.debug(msg = e.stackTraceToString())
                stateMutable.update {
                    PresentationWorkflow.Error(
                        e.message ?: e::class.simpleName ?: "Internal Error",
                        retry = ::resetState,
                    )
                }
            }
        }
    }

    private fun getAllIdentities() = identityRepository.getAll()
}
