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

import io.ktor.client.HttpClient
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import org.kapunsdk.credentials.core.VerifiableCredential
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.presentation.PresentableCredential
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.presentation.request.model.DocumentDigest
import org.kapunsdk.presentation.request.model.OID4VPVersion
import org.kapunsdk.presentation.request.model.TransactionData
import org.kapunsdk.presentation.request.model.TransactionType
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.util.Value
import org.kapunsdk.util.extensions.toValue
import org.kapunsdk.wallet.AgentInfo
import org.kapunsdk.wallet.ApiException
import org.kapunsdk.wallet.PresentationMetadata
import org.kapunsdk.wallet.credentials.presentation.AuthorizationRequestDiagnostics
import org.kapunsdk.wallet.credentials.presentation.DcqlMismatchInfo
import org.kapunsdk.wallet.crypto.SigningProvider
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.parsePresentationOffer
import org.kapunsdk.wallet.process.legacy.presentation.PresentationWorkflow
import org.kapunsdk.wallet.process.presentation.models.TransactionDataWrapper
import kotlin.time.ExperimentalTime
import kotlin.time.Instant
import org.kapunsdk.wallet.initializeProximity as parseProximityRequest

@OptIn(ExperimentalTime::class)
class PresentationProcessKt private constructor(
    private val signingProvider: SigningProvider,
    private var context: PresentationContext,
) {
    companion object {
        private val diagnosticsJson = Json { prettyPrint = true }

        suspend fun initialize(
            blob: String,
            client: HttpClient,
            signingProvider: SigningProvider,
            origin: String? = null,
            useLegacyVpToken: Boolean = false,
            zkpDeviceBindingType: String = "SIGMA",
        ): PresentationProcessKt =
            PresentationProcessKt(
                signingProvider,
                PresentationContext.Remote(
                    metadata = parsePresentationOffer(blob),
                    client = client,
                    origin = origin,
                    useLegacyVpToken = useLegacyVpToken,
                    zkpDeviceBindingType = zkpDeviceBindingType,
                ),
            )

        // The legacy controller receives a JWT over BLE but submits the response remotely.
        suspend fun initializeProximity(
            jwt: String,
            client: HttpClient,
            signingProvider: SigningProvider,
        ): PresentationProcessKt =
            PresentationProcessKt(signingProvider, PresentationContext.Remote(parseProximityRequest(jwt), client))

        fun initializeMdl(signingProvider: SigningProvider): PresentationProcessKt =
            PresentationProcessKt(signingProvider, PresentationContext.AwaitingRequest())
    }

    private val selections = mutableMapOf<String, SelectedCredential>()
    private var dcqlMismatchInfo: DcqlMismatchInfo? = null
    private val oid4VpRequest get() = (context as? PresentationContext.Oid4Vp)?.request
    val data: PresentationMetadata? get() = (context as? PresentationContext.Remote)?.metadata
    val authRequest: PresentationRequest? get() = oid4VpRequest?.parsed
    internal val requiredAuthRequest: PresentationRequest
        get() = checkNotNull(authRequest) { "Expected an OpenID4VP authorization request" }

    fun getClientId(): String = authRequest?.clientId.orEmpty()

    fun getAgentInfo(): AgentInfo = checkNotNull(data) { "No remote verifier metadata" }.agentInfo

    fun getDraftVersion(): OID4VPVersion = checkNotNull(oid4VpRequest) { "No OpenID4VP request" }.version

    internal fun receiveDocumentRequest(
        documentRequest: DocumentRequest,
        sessionTranscript: Value?,
    ) {
        check(context !is PresentationContext.Remote) { "Cannot replace a remote presentation request" }
        clearSelection()
        dcqlMismatchInfo = null
        // A failed parse must not leave the previous request available for signing.
        context = PresentationContext.AwaitingRequest(sessionTranscript)
        context =
            when (documentRequest) {
                is DocumentRequest.Mdl -> PresentationContext.ProximityMdoc(documentRequest, sessionTranscript)
                is DocumentRequest.OpenId4Vp -> PresentationContext.ProximityOid4Vp(documentRequest)
            }
    }

    fun putDocumentRequest(documentRequest: DocumentRequest) {
        receiveDocumentRequest(documentRequest, (context as? PresentationContext.AwaitingRequest)?.transcript)
    }

    fun putSessionTranscript(sessionTranscript: Value) {
        context =
            when (val current = context) {
                is PresentationContext.AwaitingRequest -> {
                    PresentationContext.AwaitingRequest(sessionTranscript)
                }

                is PresentationContext.ProximityMdoc -> {
                    PresentationContext.ProximityMdoc(
                        current.document,
                        sessionTranscript,
                    )
                }

                is PresentationContext.Oid4Vp -> {
                    current
                }
            }
    }

    fun getAuthorizationRequestForDiagnostics(): AuthorizationRequestDiagnostics {
        dcqlMismatchInfo?.let { return AuthorizationRequestDiagnostics.Dcql(it) }
        val raw = oid4VpRequest?.raw ?: return AuthorizationRequestDiagnostics.Generic("{}")
        return AuthorizationRequestDiagnostics.Generic(diagnosticsJson.encodeToString(raw))
    }

    // Keep validAt for source compatibility with existing SDK consumers.
    @Suppress("UNUSED_PARAMETER")
    fun getMatchingCredentialsProximity(
        documentRequest: DocumentRequest,
        credentials: List<CredentialModel>,
        validAt: Instant?,
    ): List<CredentialSelection> {
        val activeDocument =
            when (val current = context) {
                is PresentationContext.ProximityMdoc -> current.document
                is PresentationContext.ProximityOid4Vp -> current.document
                else -> null
            }
        if (activeDocument != documentRequest) putDocumentRequest(documentRequest)
        return matchCredentials(credentials)
    }

    @Suppress("UNUSED_PARAMETER")
    fun getMatchingCredentials(
        credentials: DocumentCandidates,
        validAt: Instant?,
    ): List<CredentialSelection> = matchDcql(credentials)

    internal fun matchCredentials(credentials: List<CredentialModel>): List<CredentialSelection> =
        when (val current = context) {
            is PresentationContext.ProximityMdoc -> listOf(matchMdocCredentials(current.document, credentials))
            is PresentationContext.Oid4Vp -> matchDcql(credentials.map { it.toVerifiableCredential() })
            is PresentationContext.AwaitingRequest -> error("Missing proximity request")
        }

    internal fun matchDcql(credentials: DocumentCandidates): List<CredentialSelection.DcqlCredentialSelection> {
        val query = authRequest?.dcqlQuery ?: return emptyList()
        val result = DcqlCredentialMatcher.match(query, credentials)
        dcqlMismatchInfo = result.diagnostics
        return result.selections
    }

    internal fun clearSelection() = selections.clear()

    private fun selection(id: String) = selections.getOrPut(id) { SelectedCredential() }

    fun putPin(
        credRepresentative: String,
        pin: String,
    ) {
        selection(credRepresentative).pin = pin
    }

    fun putPassphrase(
        credRepresentative: String,
        pin: String,
    ) {
        selection(credRepresentative).passphrase = pin
    }

    fun putFrost(
        credRepresentative: String,
        frostBlob: String,
    ) {
        selection(credRepresentative).frostBlob = frostBlob
    }

    fun putVerifiableCredential(
        credRepresentative: String,
        verifiableCredential: VerifiableCredential,
    ) {
        selection(credRepresentative).credential = verifiableCredential
    }

    fun putPresentableCredential(
        credRepresentative: String,
        credential: PresentableCredential,
    ) {
        val selected = selection(credRepresentative)
        if (selected.credential == null) selected.credential = credential.credential
    }

    fun putVerificationContent(
        credRepresentative: String,
        content: String,
    ) {
        selection(credRepresentative).verificationContent = content
    }

    internal fun usedCredentials(): List<UsedCredential> =
        selections.values.mapNotNull { selected ->
            selected.credential?.let { UsedCredential(it, selected.verificationContent) }
        }

    fun getUsedCredentials(): List<Value> =
        usedCredentials().map {
            val content = it.content?.toValue() ?: Value.Null
            Value.Object(mapOf("credential" to it.credential.toValue(), "content" to content))
        }

    fun isDcql(): Boolean = authRequest?.dcqlQuery != null

    fun isQes(): Boolean =
        getQesAuthorizationDocuments().isNotEmpty() || getQesCreationAcceptanceDocuments().isNotEmpty()

    fun getQesAuthorizationDocuments(): List<DocumentDigest> =
        transactions(TransactionType.QES_AUTHORIZATION).flatMap { it.documentDigests.orEmpty() }

    fun getQesCreationAcceptanceDocuments(): List<TransactionData> =
        transactions(TransactionType.QCERT_CREATION_ACCEPTANCE)

    private fun transactions(type: TransactionType): List<TransactionData> {
        val items =
            when (val transactions = authRequest?.transactionData) {
                is TransactionDataWrapper.UC5 -> selections.keys.flatMap { transactions.value[it].orEmpty() }
                is TransactionDataWrapper.OpenId4Vp -> transactions.value
                null -> return emptyList()
            }
        return items.map { it.second }.filter { it.type == type.serialName }
    }

    suspend fun presentCredentials(
        email: String?,
        forProximity: Boolean,
    ): PresentationWorkflow {
        val isProximity = context !is PresentationContext.Remote
        if (forProximity != isProximity) {
            return PresentationWorkflow.Error("Presentation transport does not match request")
        }
        return presentCredentials(email)
    }

    internal suspend fun presentCredentials(email: String?): PresentationWorkflow =
        try {
            val factory = PresentationInputFactory(signingProvider, email)
            when (val current = context) {
                is PresentationContext.AwaitingRequest -> {
                    PresentationWorkflow.Error("Missing proximity request")
                }

                is PresentationContext.ProximityMdoc -> {
                    PresentationWorkflow.ProximitySuccess(
                        WalletCredentialFormatRegistry.active().createProximityPresentation(
                            current.document,
                            checkNotNull(current.transcript) { "Missing session transcript" },
                            factory.forMdoc(selections.values),
                        ),
                    )
                }

                is PresentationContext.Oid4Vp -> {
                    val inputs = factory.forOid4Vp(current.request.parsed, selections)
                    val response = Oid4VpResponseBuilder(current).build(inputs)
                    PresentationSubmitter.submit(current, response)
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            PresentationWorkflow.Error(e.message ?: "Could not present credentials", e as? ApiException)
        }
}
