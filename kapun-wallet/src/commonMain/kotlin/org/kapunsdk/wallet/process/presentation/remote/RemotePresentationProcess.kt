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

package org.kapunsdk.wallet.process.presentation.remote

import io.ktor.client.HttpClient
import io.ktor.http.Url
import kotlinx.serialization.json.Json
import org.kapunsdk.trust.TrustFrameworkController
import org.kapunsdk.trust.framework.ValidationInfo
import org.kapunsdk.trust.model.CheckStatus
import org.kapunsdk.trust.model.RpTrustEvaluation
import org.kapunsdk.trust.model.TrustMethod
import org.kapunsdk.trust.model.TrustReason
import org.kapunsdk.wallet.AgentParseException
import org.kapunsdk.wallet.ApiException
import org.kapunsdk.wallet.GenericException
import org.kapunsdk.wallet.VerifierParseException
import org.kapunsdk.wallet.WalletBackend
import org.kapunsdk.wallet.credentials.ViewModelFactory
import org.kapunsdk.wallet.credentials.activity.ActivityRepository
import org.kapunsdk.wallet.credentials.credential.CredentialsRepository
import org.kapunsdk.wallet.credentials.identity.IdentityRepository
import org.kapunsdk.wallet.credentials.identity.IdentityUiModel
import org.kapunsdk.wallet.credentials.oca.OcaRepository
import org.kapunsdk.wallet.credentials.oca.networking.OcaServiceController
import org.kapunsdk.wallet.credentials.presentation.CredentialSelectionUiModel
import org.kapunsdk.wallet.credentials.presentation.PresentationUiModel
import org.kapunsdk.wallet.credentials.presentation.getRequestedLoa
import org.kapunsdk.wallet.crypto.SecureHardwareAccess
import org.kapunsdk.wallet.crypto.SigningProvider
import org.kapunsdk.wallet.extensions.asErrorState
import org.kapunsdk.wallet.extensions.pop
import org.kapunsdk.wallet.keyvalue.KeyValueEntry
import org.kapunsdk.wallet.keyvalue.KeyValueRepository
import org.kapunsdk.wallet.process.ProcessStep
import org.kapunsdk.wallet.process.legacy.presentation.PresentationWorkflow
import org.kapunsdk.wallet.process.presentation.CredentialSelection
import org.kapunsdk.wallet.process.presentation.CredentialSelectionMapper
import org.kapunsdk.wallet.process.presentation.ErrorModel
import org.kapunsdk.wallet.process.presentation.PresentationProcess
import org.kapunsdk.wallet.process.presentation.PresentationProcessKt
import org.kapunsdk.wallet.process.presentation.selectCredentials
import org.kapunsdk.wallet.process.refresh.eaa.EaaRefreshProcess
import org.kapunsdk.wallet.process.refresh.eaa.EaaRefreshProcessStep
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject

class RemotePresentationProcess(
    private val client: HttpClient,
    private val walletBackend: WalletBackend,
    private val signingProvider: SigningProvider,
    private val trustController: TrustFrameworkController,
    private val identityRepository: IdentityRepository,
    private val credentialsRepository: CredentialsRepository,
    private val activityRepository: ActivityRepository,
    private val keyValueRepository: KeyValueRepository,
    private val viewModelFactory: ViewModelFactory,
    private val json: Json,
) : PresentationProcess(trustController),
    KoinComponent {
    private lateinit var presentationProcess: PresentationProcessKt

    private var requestValidation: ValidationInfo? = null
    private var blocked: RemotePresentationProcessStep.Error? = null

    private fun blockRequest(evaluation: RpTrustEvaluation): RemotePresentationProcessStep.Error =
        RemotePresentationProcessStep
            .Error(
                errorMessage = if (evaluation.isInvalid) "Invalid request" else "Unable to verify request",
                errorCode = evaluation.reasons.firstOrNull()?.name,
                rpTrust = evaluation,
            ).also { blocked = it }

    private var presentationScope: String? = null
    private var authSession: String? = null

    suspend fun startPresentationProcess(
        qrCodeData: String,
        presentationScope: String? = null,
        authSession: String? = null,
        isDCApi: Boolean = false,
        @Suppress("UNUSED_PARAMETER") selectedId: String? = null,
        origin: String? = null,
        useLegacyVpToken: Boolean = false,
        zkpDeviceBindingType: String = "SIGMA",
    ): RemotePresentationProcessStep {
        return try {
            presentationProcess =
                PresentationProcessKt.initialize(
                    qrCodeData,
                    client,
                    signingProvider,
                    origin = origin,
                    useLegacyVpToken = useLegacyVpToken,
                    zkpDeviceBindingType = zkpDeviceBindingType,
                )
            val request = presentationProcess.requiredAuthRequest
            if (request.clientId.isBlank()) {
                return blockRequest(
                    RpTrustEvaluation(
                        TrustMethod.UNSUPPORTED,
                        validity = CheckStatus.FAILED,
                        reasons = listOf(TrustReason.REQUEST_MALFORMED),
                    ),
                )
            }
            initializeMetadata(
                qrCodeData,
                origin,
                request,
                presentationProcess.data?.originalJwt,
            ).getOrThrow()
            this.presentationScope = presentationScope
            this.authSession = authSession
            val evaluation = trustFlow.agentInformation.rpTrust ?: RpTrustEvaluation(TrustMethod.UNSUPPORTED)
            if (evaluation.isBlocked) return blockRequest(evaluation)
            if (isDCApi && presentationProcess.getDraftVersion().version >= 28 &&
                checkOrigins(origin, request.expectedOrigins).isFailure
            ) {
                return blockRequest(
                    evaluation.copy(validity = CheckStatus.FAILED, reasons = listOf(TrustReason.ORIGIN_MISMATCH)),
                )
            }
            // Swiss and EU authorization has already been evaluated against validated statements.
            requestValidation =
                if (evaluation.authorization == CheckStatus.PASSED) {
                    ValidationInfo(isValid = true)
                } else {
                    trustFlow.validatePresentationRequest(request)
                }
            if (requestValidation?.isValid == false) {
                return blockRequest(
                    evaluation.copy(
                        authorization = CheckStatus.FAILED,
                        reasons = listOf(TrustReason.CLAIMS_NOT_ALLOWED),
                    ),
                )
            }
            RemotePresentationProcessStep.ConnectionDetails(trustFlow.agentInformation)
        } catch (e: ApiException) {
            val verifier = (e as? ApiException.AgentParse)?.v1 as? AgentParseException.Verifier
            if (verifier != null) {
                val reason =
                    when (verifier.v1) {
                        is VerifierParseException.CertificateParseException -> TrustReason.CERTIFICATE_INVALID
                        else -> TrustReason.REQUEST_MALFORMED
                    }
                return blockRequest(
                    RpTrustEvaluation(TrustMethod.UNSUPPORTED, validity = CheckStatus.FAILED, reasons = listOf(reason)),
                )
            }
            val info = e.asErrorState()

            if ((e is ApiException.Generic) &&
                (e.v1 is GenericException.Network) &&
                (e.v1.status == 404.toUShort())
            ) {
                RemotePresentationProcessStep.Error(
                    errorMessage = "The presentation request is expired. Please regenerate it and try again.",
                    errorCode = info.code,
                    cause = info.cause,
                )
            } else {
                RemotePresentationProcessStep.Error(
                    errorMessage = info.messageOrCode,
                    errorCode = info.code,
                    cause = info.cause,
                )
            }
        } catch (e: Exception) {
            RemotePresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown error",
                cause = e,
            )
        }
    }

    suspend fun continueAfterConnectionTrust(): ProcessStep =
        blocked ?: if (presentationProcess.isQes()) {
            RemotePresentationProcessStep.QesProcessStep.Preview(trustFlow.agentInformation)
        } else {
            continueWithCredentialSelection()
        }

    suspend fun continueAfterCreationAcceptance(): ProcessStep =
        RemotePresentationProcessStep.QesProcessStep.SignDocument(
            trustFlow.agentInformation,
            presentationProcess.getQesAuthorizationDocuments(),
        )

    suspend fun continueWithCredentialSelection(allowUsedCredentials: Boolean = false): RemotePresentationProcessStep {
        try {
            val allIdentities = getAllIdentities().mapNotNull { viewModelFactory.getIdentityUiModel(it) }

            val request = presentationProcess.requiredAuthRequest
            val requestedLoA = trustFlow.agentInformation.getRequestedLoa()
            blocked?.let { return it }
            val validationInfo = requestValidation
            val allowed = trustFlow.getAllowedDocuments(request, allowUsedCredentials)
            val matches =
                presentationProcess
                    .matchCredentials(allowed)
                    .map { it.filterForRequestedLoa(requestedLoA) }
                    .shuffled()

            if (!matches.hasCompleteOptions()) {
                val includingUsed = trustFlow.getAllowedDocuments(request, true)
                val usedMatches = presentationProcess.matchCredentials(includingUsed)
                val identityIds = includingUsed.map { it.identityId }.toSet()
                val refreshable = identityIds.any { identityRepository.getById(it)?.tokens?.refreshToken != null }
                if (refreshable && usedMatches.hasCompleteOptions()) {
                    return RemotePresentationProcessStep.OutOfTokens(
                        isRefreshable = true,
                        identityIdsToRefresh = identityIds,
                    )
                }
            }
            return buildCredentialSelectionFromMatches(matches, allIdentities, validationInfo)
        } catch (e: ApiException) {
            val info = e.asErrorState()
            return RemotePresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            return RemotePresentationProcessStep.Error(
                errorMessage =
                    e.message ?: e::class.simpleName ?: "Unknown Error",
                cause = e,
            )
        }
    }

    private fun buildCredentialSelectionFromMatches(
        matches: List<CredentialSelection>,
        allIdentities: List<IdentityUiModel>,
        validationInfo: ValidationInfo?,
    ): RemotePresentationProcessStep {
        val mapper = CredentialSelectionMapper(allIdentities, credentialsRepository, viewModelFactory)
        val credentialUseCaseList = mapper.map(matches)
        return RemotePresentationProcessStep.CredentialSelection(
            PresentationUiModel(
                presentationProcess.getClientId(),
                credentialUseCaseList,
                "",
                "",
                trustFlow.agentInformation.getRequestedLoa(),
                presentationProcess.getAuthorizationRequestForDiagnostics(),
            ),
            trustFlow.agentInformation,
            validationInfo = validationInfo,
        )
    }

    suspend fun continueWithSelectedCredential(
        credentialMapping: Map<String, CredentialSelectionUiModel>,
    ): ProcessStep {
        try {
            blocked?.let { return it }
            val prompts = presentationProcess.selectCredentials(credentialMapping, json)
            return continueWithPinOrPassphrase(prompts.pin, prompts.passphrase)
        } catch (e: ApiException) {
            val info = e.asErrorState()
            return RemotePresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            return RemotePresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown Error",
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
            return RemotePresentationProcessStep.EnterPin(c, credentialsWithPin, credentialsWithFrost)
        } else {
            val d = credentialsWithFrost.pop()
            if (d != null) {
                val frostBlob = identityRepository.getById(d.value.credential.identityId)?.frostBlob
                if (frostBlob != null) {
                    presentationProcess.putFrost(d.key, frostBlob)
                } else {
                    return RemotePresentationProcessStep.Error(errorMessage = "Frost Blob is null")
                }
                return RemotePresentationProcessStep.EnterPassphrase(d, credentialsWithFrost)
            } else {
                return finalizeWithSelectedCredential()
            }
        }
    }

    private suspend fun finalizeWithSelectedCredential(): ProcessStep =
        if (presentationProcess.isQes()) {
            val creationDocuments = presentationProcess.getQesCreationAcceptanceDocuments()
            if (creationDocuments.isEmpty()) {
                RemotePresentationProcessStep.QesProcessStep.SignDocument(
                    trustFlow.agentInformation,
                    presentationProcess.getQesAuthorizationDocuments(),
                )
            } else {
                RemotePresentationProcessStep.QesProcessStep.CreationAcceptance(
                    trustFlow.agentInformation,
                    creationDocuments,
                )
            }
        } else {
            finalize()
        }

    suspend fun finalize(): RemotePresentationProcessStep {
        blocked?.let { return it }
        try {
            val email = keyValueRepository.getFor(KeyValueEntry.BACKUP_EMAIL_USED)
            val result = presentationProcess.presentCredentials(email)
            if (result is PresentationWorkflow.DcApiSuccess || result is PresentationWorkflow.Success) {
                recordPresentation()
            }
            when (result) {
                is PresentationWorkflow.DcApiSuccess -> {
                    return RemotePresentationProcessStep.DcApiSuccess(json.encodeToString(result.vpToken))
                }

                is PresentationWorkflow.Success -> {
                    return RemotePresentationProcessStep.Success(
                        message = result.message,
                        redirectUri = result.redirectUri,
                        presentationScope = presentationScope,
                        authSession = authSession,
                        pdiSession = result.presentationDuringIssuanceSession,
                        isQes = presentationProcess.isQes(),
                    )
                }

                is PresentationWorkflow.Error -> {
                    return RemotePresentationProcessStep.Error(
                        errorMessage = "Credential presentation error",
                        errorCode = result.code,
                        cause = result.error,
                    )
                }

                else -> {
                    return RemotePresentationProcessStep.Error(errorMessage = "Unknown credential presentation result")
                }
            }
        } catch (e: ApiException) {
            val info = e.asErrorState()
            return RemotePresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            return RemotePresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown Error",
                cause = e,
            )
        }
    }

    /**
     * Refresh credentials for the given identities and, if successful, rerun credential selection.
     * Returns an Error step if refresh fails for all identities.
     */
    suspend fun refreshAndReSelect(identityIds: Set<Long>): ProcessStep {
        // Lazy inject refresh dependencies here to avoid changing constructor
        val secureHardwareAccess: SecureHardwareAccess by inject()
        val ocaRepository: OcaRepository by inject()
        val ocaServiceController: OcaServiceController by inject()

        return try {
            var anySuccess = false
            var lastError: EaaRefreshProcessStep.Error? = null
            for (id in identityIds) {
                val identity = identityRepository.getById(id) ?: continue
                val identityUi = viewModelFactory.getIdentityUiModel(identity) ?: continue
                val refresh =
                    EaaRefreshProcess(
                        walletBackend,
                        trustController,
                        credentialsRepository,
                        identityRepository,
                        secureHardwareAccess,
                        signingProvider,
                        ocaRepository,
                        ocaServiceController,
                        activityRepository,
                        keyValueRepository,
                    )
                when (val res = refresh.startEaaRefresh(identityUi)) {
                    is EaaRefreshProcessStep.Success -> {
                        anySuccess = true
                    }

                    is EaaRefreshProcessStep.Error -> {
                        lastError = res
                    }
                }
            }
            if (anySuccess) {
                continueWithCredentialSelection()
            } else {
                val isRefreshable =
                    identityIds.any { id ->
                        identityRepository.getById(id)?.tokens?.refreshToken != null
                    }
                val model =
                    ErrorModel(
                        message = lastError?.errorMessage ?: "No credentials refreshed",
                        code = lastError?.errorCode,
                        cause = lastError?.cause,
                    )
                RemotePresentationProcessStep.OutOfTokens(
                    isRefreshable = isRefreshable,
                    identityIdsToRefresh = identityIds,
                    error = model,
                )
            }
        } catch (e: ApiException) {
            val info = e.asErrorState()
            RemotePresentationProcessStep.Error(
                errorMessage = info.messageOrCode,
                errorCode = info.code,
                cause = info.cause,
            )
        } catch (e: Exception) {
            RemotePresentationProcessStep.Error(
                errorMessage = e.message ?: e::class.simpleName ?: "Unknown Error",
                cause = e,
            )
        }
    }

    private fun getAllIdentities() = identityRepository.getAll()

    private fun List<CredentialSelection>.hasCompleteOptions(): Boolean =
        all { it !is CredentialSelection.DcqlCredentialSelection || it.dcqlSetOptions.hasCompleteOption() }

    private fun recordPresentation() {
        val agent = trustFlow.agentInformation
        for (used in presentationProcess.usedCredentials()) {
            used.markUsedIfRefreshable(identityRepository, credentialsRepository, json)
            activityRepository.insertVerification(
                used.content ?: "{}",
                agent.identityTrust,
                agent.verificationTrust,
                agent.isVerified,
                agent.isTrusted,
                used.credential.identityId,
                used.credential.id,
                agent.trustFrameworkId,
                baseUrl = agent.domain,
                agentDisplayName = agent.displayName,
                agentLogoUri = agent.logoUri,
            )
        }
    }

    private fun checkOrigins(
        origin: String?,
        expectedOrigins: List<String>?,
    ): Result<Unit> {
        val originHost = origin?.let { Url(it).host }
        val expectedHosts = expectedOrigins?.map { it.removePrefix("https://").removePrefix("http://") }?.toSet()

        if (originHost == null || expectedHosts.isNullOrEmpty() || !expectedHosts.contains(originHost)) {
            return Result.failure(
                IllegalArgumentException("Origin $origin is not in the list of expected origins: $expectedOrigins"),
            )
        }
        return Result.success(Unit)
    }
}
