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

@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package org.kapunsdk.wallet.process.presentation

import io.ktor.client.HttpClient
import io.ktor.client.plugins.ResponseException
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.bodyAsText
import io.ktor.http.parameters
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.kapunsdk.credentials.JwkThumbprint
import org.kapunsdk.credentials.models.credential.CredentialMetadata
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.credentials.models.credential.CredentialType
import org.kapunsdk.credentials.models.metadata.KeyAssurance
import org.kapunsdk.credentials.models.metadata.KeyMaterial
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.presentation.request.VersionedPresentationRequest
import org.kapunsdk.presentation.request.model.DocumentDigest
import org.kapunsdk.presentation.request.model.OID4VPVersion
import org.kapunsdk.presentation.request.model.TransactionData
import org.kapunsdk.presentation.request.model.TransactionType
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.serializeCredential
import org.kapunsdk.util.extensions.*
import org.kapunsdk.util.log.Logger
import org.kapunsdk.wallet.credentials.metadata.toKeyAssurance
import org.kapunsdk.wallet.credentials.presentation.AuthorizationRequestDiagnostics
import org.kapunsdk.wallet.credentials.presentation.DcqlMismatchInfo
import org.kapunsdk.wallet.credentials.presentation.LoA
import org.kapunsdk.wallet.crypto.SigningProvider
import org.kapunsdk.wallet.extensions.decodeMetadata
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.kapunsdk.wallet.formats.WalletProximityMatchRequest
import org.kapunsdk.wallet.formats.WalletProximityPresentationInput
import org.kapunsdk.wallet.formats.WalletProximityRequestedItem
import org.kapunsdk.wallet.process.legacy.presentation.PresentationWorkflow
import org.kapunsdk.wallet.process.presentation.models.TransactionDataWrapper
import uniffi.kapun_credential_core_rust.SignatureCreator
import uniffi.kapun_credential_core_rust.VerifiableCredential
import uniffi.kapun_credential_core_rust.generateNonce
import uniffi.kapun_crypto_rust.sha256Rs
import uniffi.kapun_dcql_rust.ClaimsQuery
import uniffi.kapun_dcql_rust.DcqlQuery
import uniffi.kapun_dcql_rust.parseCredential
import uniffi.kapun_dcql_rust.selectParsedCredentialsWithInfo
import uniffi.kapun_presentation_rust.PresentableCredential
import uniffi.kapun_util_rust.Value
import uniffi.kapun_util_rust.encodeCbor
import uniffi.kapun_wallet_rust.*
import kotlin.collections.set
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

// / TODO: make typealiases for the different usecases/usecaseoption

// / 1) usecase
//      2)  (UseCase) options --> wird gefiltert nur erste option Hier haben wir immer nur eins
//         3) Credential Types (Query)
//            4) Actual Credentials

typealias DocumentCandidates = List<VerifiableCredential>
typealias PresentableDocumentCandidates = List<PresentableCredential>
typealias PresentationUsecase = List<PresentableDocumentCandidates>

@OptIn(ExperimentalTime::class)
class PresentationProcessKt private constructor(
    private val client: HttpClient?,
    private val signingProvider: SigningProvider,
    val data: PresentationMetadata?,
    private val versionedAuthRequest: VersionedPresentationRequest? =
        data?.let {
            PresentationRequest.detectProtocolVersionAndParse(
                it.authorizationRequest,
            )
        },
    val authRequest: PresentationRequest? = versionedAuthRequest?.request,
    private val stateData: MutableMap<String, Value> = mutableMapOf(),
    private val origin: String?,
    private var documentRequest: DocumentRequest? = null,
    private var sessionTranscript: Value? = null,
    private var dcqlMismatchInfo: DcqlMismatchInfo? = null,
    private var useLegacyVpToken: Boolean = false,
    private var zkpDeviceBindingType: String = "SIGMA",
) {
    companion object {
        suspend fun initialize(
            blob: String,
            client: HttpClient,
            signingProvider: SigningProvider,
            origin: String? = null,
            useLegacyVpToken: Boolean = false,
            zkpDeviceBindingType: String = "SIGMA",
        ): PresentationProcessKt {
            val result = parsePresentationOffer(blob)
            return PresentationProcessKt(
                client,
                signingProvider,
                result,
                origin = origin,
                useLegacyVpToken = useLegacyVpToken,
                zkpDeviceBindingType = zkpDeviceBindingType,
            )
        }

        fun initializeProximity(
            jwt: String,
            client: HttpClient,
            signingProvider: SigningProvider,
        ): PresentationProcessKt = initializeProximity(jwt, client, signingProvider)

        fun initializeMdl(signingProvider: SigningProvider): PresentationProcessKt =
            PresentationProcessKt(client = null, signingProvider, data = null, origin = null)
    }

    fun getClientId(): String = authRequest!!.clientId

    fun getAgentInfo(): AgentInfo = this.data!!.agentInfo

    fun getDraftVersion(): OID4VPVersion = versionedAuthRequest!!.version

    fun putDocumentRequest(documentRequest: DocumentRequest) {
        this.documentRequest = documentRequest
    }

    fun putSessionTranscript(sessionTranscript: Value) {
        this.sessionTranscript = sessionTranscript
    }

    // Returns the VP authorization request (as pretty-printed json)
    fun getAuthorizationRequestForDiagnostics(): AuthorizationRequestDiagnostics =
        this.dcqlMismatchInfo?.let {
            AuthorizationRequestDiagnostics.Dcql(
                it,
            )
        } ?: run {
            val prettyJson =
                Json {
                    prettyPrint = true
                }
            AuthorizationRequestDiagnostics.Generic(prettyJson.encodeToString(this.data!!.authorizationRequest))
        }

    fun getMatchingCredentialsProximity(
        documentRequest: DocumentRequest,
        credentials: List<CredentialModel>,
        validAt: Instant?,
    ): List<CredentialSelection> {
        val mdlRequest = documentRequest as? DocumentRequest.Mdl ?: return emptyList()
        val registry = WalletCredentialFormatRegistry.active()
        val documentCandidates =
            mdlRequest.documents.map { requestedDocument ->
                val request =
                    WalletProximityMatchRequest(
                        documentType = requestedDocument.documentType,
                        requestedItems =
                            requestedDocument.requestedDocumentItems.map {
                                WalletProximityRequestedItem(it.namespace, it.elementIdentifier)
                            },
                    )
                credentials.mapNotNull { credential ->
                    val metadataFormatId = credential.credentialType.name
                    val match =
                        registry.matchProximity(metadataFormatId, credential.payload, request) ?: return@mapNotNull null
                    PresentableCredential(
                        VerifiableCredential(
                            credential.id,
                            credential.identityId,
                            credential.name,
                            json.encodeToString(credential.metadata),
                            credential.payload,
                        ),
                        "",
                        match.values,
                        "",
                    )
                }
            }
        return listOf(CredentialSelection.ProximityCredentialSelection(documentCandidates))
    }

    fun getMatchingCredentials(
        credentials: DocumentCandidates,
        validAt: Instant?,
    ): List<CredentialSelection> {
        val dcqlQuery = authRequest?.dcqlQuery ?: return emptyList()
        val identityMap =
            credentials.associate {
                val metadata = CredentialMetadata.fromString(it.metadata)
                it.payload to Pair(it.identityId, metadata?.credentialType ?: CredentialType.Unknown)
            }
        // Keep one candidate per credential type in an issuance batch. Different formats can
        // coexist on an identity and each selected provider gets a chance to normalize its data.
        val batchCandidates =
            credentials.distinctBy {
                val credentialType =
                    CredentialMetadata.fromString(it.metadata)?.credentialType ?: CredentialType.Unknown
                it.identityId to credentialType
            }
        val registry = WalletCredentialFormatRegistry.active()
        val serializedCandidates =
            batchCandidates.map { credential ->
                val metadataFormatId = identityMap[credential.payload]?.second?.name ?: CredentialType.Unknown.name
                registry.normalizePayload(metadataFormatId, credential.payload)
            }

        val parsedCredentials = serializedCandidates.mapNotNull(::parseCredential)
        val result = selectParsedCredentialsWithInfo(dcqlQuery, parsedCredentials)

        val selectionAdjustment = registry.prioritizeCredentialSets(dcqlQuery, result.setOptions)
        val setOptions = selectionAdjustment?.setOptions ?: result.setOptions
        val zkpOptions = selectionAdjustment?.equalityProofClaims?.let(::ZkpOptions)

        this.dcqlMismatchInfo =
            DcqlMismatchInfo(
                query = dcqlQuery,
                mismatches = result.mismatches,
                identityMap = identityMap,
            )

        var resultOptions =
            setOptions.map { option ->
                CredentialSelection.DcqlCredentialSelection(
                    dcqlQuery,
                    option.purpose,
                    CredentialSetOptionsKt(
                        setOptions =
                            option.setOptions.map { queryOptions ->
                                // Prefer the option that includes the most available credentials.
                                queryOptions
                                    .sortedBy { it.options.size }
                                    .reversed()
                                    .map { setOption ->
                                        CredentialSetOptionsKt.SetOptionKt(
                                            queryId = setOption.id,
                                            credentialOptions =
                                                setOption.options.map { selected ->
                                                    val selectedPayload = selected.credential.serializeCredential()
                                                    val credential =
                                                        credentials.firstOrNull { candidate ->
                                                            val formatId =
                                                                candidate.decodeMetadata()?.credentialType?.name
                                                                    ?: CredentialType.Unknown.name
                                                            registry.normalizePayload(formatId, candidate.payload) ==
                                                                selectedPayload
                                                        } ?: return emptyList()
                                                    val relevantQuery =
                                                        dcqlQuery.credentials?.firstOrNull { it.id == setOption.id }
                                                            ?: return emptyList()
                                                    if (
                                                        credential.decodeMetadata()?.keyMaterial ==
                                                        KeyMaterial.Local.ClaimBased &&
                                                        relevantQuery.requireCryptographicHolderBinding == true
                                                    ) {
                                                        return emptyList()
                                                    }
                                                    CredentialSetOptionsKt.SetOptionKt.DisclosureKt(
                                                        selectedCredential = selected.credential,
                                                        selectedVerifiableCredential = credential,
                                                    )
                                                },
                                        )
                                    }
                            },
                        zkpOptions = zkpOptions,
                    ),
                )
            }
        if (dcqlQuery.credentialSets?.isNotEmpty() == true) {
            val missingSets = dcqlQuery.credentialSets!!.size - resultOptions.size
            if (missingSets > 0) {
                resultOptions = resultOptions.toMutableList()
                repeat(missingSets) {
                    resultOptions.add(
                        CredentialSelection.DcqlCredentialSelection(
                            dcqlQuery,
                            null,
                            CredentialSetOptionsKt(setOptions = emptyList(), zkpOptions = null),
                        ),
                    )
                }
            }
        }
        return resultOptions
    }

    fun putPin(
        credRepresentative: String,
        pin: String,
    ) {
        val d = this.stateData.getOrPut(credRepresentative) { Value.Object(mutableMapOf()) }
        val obj = d.asObject()?.toMutableMap() ?: return
        obj.put("pin", Value.String(pin))
        this.stateData.put(credRepresentative, Value.Object(obj))
    }

    fun putPassphrase(
        credRepresentative: String,
        pin: String,
    ) {
        val d = this.stateData.getOrPut(credRepresentative) { Value.Object(mutableMapOf()) }
        val obj = d.asObject()?.toMutableMap() ?: return
        obj.put("passphrase", Value.String(pin))
        this.stateData.put(credRepresentative, Value.Object(obj))
    }

    fun putFrost(
        credRepresentative: String,
        frostBlob: String,
    ) {
        val d = this.stateData.getOrPut(credRepresentative) { Value.Object(mutableMapOf()) }
        val obj = d.asObject()?.toMutableMap() ?: return
        obj.put("frostBlob", Value.String(frostBlob))
        this.stateData.put(credRepresentative, Value.Object(obj))
    }

    fun putVerifiableCredential(
        credRepresentative: String,
        verifiableCredential: VerifiableCredential,
    ) {
        val vc = verifiableCredential.toValue()
        val d = this.stateData.getOrPut(credRepresentative) { Value.Object(mutableMapOf()) }
        val obj = d.asObject()?.toMutableMap() ?: return
        obj.put("credential", vc)
        this.stateData.put(credRepresentative, Value.Object(obj))
    }

    fun isDcql(): Boolean = this.authRequest?.dcqlQuery != null

    fun isQes(): Boolean =
        getQesAuthorizationDocuments().isNotEmpty() || getQesCreationAcceptanceDocuments().isNotEmpty()

    fun getQesAuthorizationDocuments(): List<DocumentDigest> =
        when (authRequest?.transactionData) {
            is TransactionDataWrapper.UC5 -> {
                stateData.keys
                    .mapNotNull {
                        (authRequest.transactionData as TransactionDataWrapper.UC5)
                            .value
                            .get(it)
                            ?.map { it.second }
                            ?.filter {
                                it.type == TransactionType.QES_AUTHORIZATION.serialName
                            }
                    }.flatten()
                    .mapNotNull { it.documentDigests }
                    .flatten()
            }

            is TransactionDataWrapper.OpenId4Vp -> {
                (authRequest.transactionData as TransactionDataWrapper.OpenId4Vp)
                    .value
                    .map { it.second }
                    .filter {
                        it.type == TransactionType.QES_AUTHORIZATION.serialName
                    }?.mapNotNull { it.documentDigests }
                    ?.flatten() ?: emptyList()
            }

            null -> {
                emptyList()
            }
        }

    fun getQesCreationAcceptanceDocuments(): List<TransactionData> =
        when (authRequest?.transactionData) {
            is TransactionDataWrapper.UC5 -> {
                stateData.keys
                    .mapNotNull {
                        (authRequest.transactionData as TransactionDataWrapper.UC5)
                            .value
                            .get(it)
                            ?.map { it.second }
                            ?.filter {
                                it.type == TransactionType.QCERT_CREATION_ACCEPTANCE.serialName
                            }
                    }.flatten()
            }

            is TransactionDataWrapper.OpenId4Vp -> {
                (authRequest.transactionData as TransactionDataWrapper.OpenId4Vp)
                    .value
                    .map { it.second }
                    .filter {
                        it.type == TransactionType.QCERT_CREATION_ACCEPTANCE.serialName
                    } ?: emptyList()
            }

            null -> {
                emptyList()
            }
        }

    fun getUsedCredentials(): List<Value> {
        val creds = mutableListOf<Value>()
        for (rep in this.stateData) {
            val c = rep.value["credential"]
            val content = rep.value["verificationContent"]
            creds.add(Value.Object(mapOf("credential" to c, "content" to content)))
        }
        return creds
    }

    suspend fun presentCredentials(
        email: String?,
        forProximity: Boolean,
    ): PresentationWorkflow {
        if (data == null) {
            if (!forProximity) return PresentationWorkflow.Error("need data for non proximity")
            val mdlRequest =
                documentRequest as? DocumentRequest.Mdl
                    ?: return PresentationWorkflow.Error("Need an mdoc proximity request")
            val proximityCredentials = mutableListOf<WalletProximityPresentationInput>()
            for (rep in stateData) {
                val credential: VerifiableCredential =
                    rep.value["credential"].transform()
                        ?: return PresentationWorkflow.Error(code = "Invalid verifiable credential")
                val metadata =
                    credential.decodeMetadata()
                        ?: return PresentationWorkflow.Error("Failed to decode credential metadata")
                val nativeSigner =
                    signingProvider.getNativeSigner(
                        keyMaterial = metadata.keyMaterial,
                        pin = rep.value["pin"].asString(),
                        frostBlob = rep.value["frostBlob"].asString(),
                        passphrase = rep.value["passphrase"].asString(),
                        email = email,
                    ) ?: return PresentationWorkflow.Error("No access to secure hardware")
                proximityCredentials +=
                    WalletProximityPresentationInput(
                        payload = credential.payload,
                        signer = nativeSigner.asCredentialSignatureCreator(),
                    )
            }
            return runCatching {
                PresentationWorkflow.ProximitySuccess(
                    WalletCredentialFormatRegistry.active().createProximityPresentation(
                        mdlRequest,
                        sessionTranscript ?: error("Missing session transcript"),
                        proximityCredentials,
                    ),
                )
            }.getOrElse { PresentationWorkflow.Error(it.message ?: "Could not create proximity presentation") }
        }

        val query =
            authRequest?.dcqlQuery
                ?: return PresentationWorkflow.Error("No supported DCQL credential query found")
        val nonce =
            data.authorizationRequest["nonce"].asString()
                ?: return PresentationWorkflow.Error(code = "No nonce")
        val audience =
            data.authorizationRequest["client_id"].asString()
                ?: origin
                ?: return PresentationWorkflow.Error(code = "No client id")
        val responseUri = data.authorizationRequest["response_uri"].asString()
        val responseMode = data.authorizationRequest["response_mode"].asString()
        val clientMetadata = data.authorizationRequest["client_metadata"]
        val mdocGeneratedNonce = generateNonce(32UL)
        val jwkThumbprint =
            if (responseMode == "direct_post.jwt" || responseMode == "dc_api.jwt") {
                val jwks = clientMetadata["jwks"]["keys"]
                val key =
                    JwkThumbprint.getEncryptionKey(jwks)
                        ?: return PresentationWorkflow.Error("Encryption key not found")
                runCatching { JwkThumbprint.thumbprint(key) }
                    .onFailure { e -> Logger("MDOC").error("Failed to create jwk thumbprint: $e") }
                    .getOrNull()
                    ?: return PresentationWorkflow.Error("Failed to create jwk thumbprint")
            } else {
                null
            }

        val inputs = mutableListOf<WalletCredentialPresentationInput>()
        for ((queryId, selected) in stateData) {
            val credential: VerifiableCredential =
                selected["credential"].transform()
                    ?: return PresentationWorkflow.Error(code = "Invalid verifiable credential")
            val metadata =
                credential.decodeMetadata()
                    ?: return PresentationWorkflow.Error("Failed to decode credential metadata")
            val credentialQuery =
                query.credentials?.firstOrNull { it.id == queryId }
                    ?: return PresentationWorkflow.Error(code = "CredentialQuery not found")
            val nativeSigner =
                signingProvider.getNativeSigner(
                    keyMaterial = metadata.keyMaterial,
                    pin = selected["pin"].asString(),
                    frostBlob = selected["frostBlob"].asString(),
                    passphrase = selected["passphrase"].asString(),
                    email = email,
                )
            if (nativeSigner == null && metadata.keyMaterial !is KeyMaterial.Local.ClaimBased) {
                return PresentationWorkflow.Error("No access to secure hardware")
            }
            inputs +=
                WalletCredentialPresentationInput(
                    queryId = queryId,
                    metadataFormatId = metadata.credentialType.name,
                    payload = credential.payload,
                    query = credentialQuery,
                    transactionData = authRequest.transactionData?.getForCredential(queryId)?.map { it.first },
                    signer = nativeSigner?.asCredentialSignatureCreator(),
                    signerPublicKey = nativeSigner?.publicKey(),
                )
        }

        val presentationContext =
            WalletCredentialPresentationContext(
                audience = audience,
                nonce = nonce,
                responseUri = responseUri,
                responseMode = responseMode,
                transactionDataSpecVersion = authRequest.transactionData?.specVersion(),
                jwkThumbprint = jwkThumbprint,
                zkpIssuerPublicKey = authRequest.zkp?.issuerPk,
                zkpIssuerId = authRequest.zkp?.issuerId,
                zkpIssuerKeyId = authRequest.zkp?.issuerKeyId,
                deviceBindingType = zkpDeviceBindingType,
            )
        val credentialPresentations =
            try {
                WalletCredentialFormatRegistry.active().createPresentations(inputs, presentationContext)
            } catch (e: Exception) {
                return PresentationWorkflow.Error(e.message ?: "Could not create credential presentation")
            }
        val presentationsByQuery = credentialPresentations.associateBy { it.queryId }
        val combinedVpToken =
            Value.Object(
                inputs.associate { input ->
                    val token =
                        presentationsByQuery[input.queryId]?.token
                            ?: return PresentationWorkflow.Error(
                                "Format provider returned no token for ${input.queryId}",
                            )
                    input.queryId to
                        if (useLegacyVpToken) Value.String(token) else Value.Array(listOf(Value.String(token)))
                },
            )
        val state = data.authorizationRequest["state"].asString()
        val response =
            if (responseMode == "direct_post.jwt" || responseMode == "dc_api.jwt") {
                val encryptedToken =
                    try {
                        encryptVpTokenResponse(
                            combinedVpToken,
                            mdocGeneratedNonce,
                            nonce.encodeToByteArray(),
                            state,
                            clientMetadata,
                        )
                    } catch (e: Exception) {
                        return PresentationWorkflow.Error(e.message ?: "Could not encrypt presentation")
                    }
                Value.Object(mapOf("response" to Value.String(encryptedToken)))
            } else {
                Value.Object(
                    listOfNotNull(
                        "vp_token" to combinedVpToken,
                        if (state != null) "state" to Value.String(state) else null,
                    ).toMap(),
                )
            }

        if (responseMode == "dc_api" || responseMode == "dc_api.jwt") {
            return PresentationWorkflow.DcApiSuccess(response)
        }
        if (responseUri == null) return PresentationWorkflow.Error("no response uri")
        return try {
            val result =
                client!!.submitForm(
                    url = responseUri,
                    formParameters =
                        parameters {
                            for (entry in response.asObject() ?: emptyMap()) {
                                when (val value = entry.value) {
                                    is Value.String -> append(entry.key, value.v1)
                                    else -> append(entry.key, Json.encodeToString(value))
                                }
                            }
                        },
                )
            try {
                val body = json.parseToJsonElement(result.bodyAsText())
                val redirectUri = body.jsonObject["redirect_uri"]?.jsonPrimitive?.contentOrNull
                val presentationDuringIssuance =
                    body.jsonObject["presentation_during_issuance_session"]?.jsonPrimitive?.contentOrNull
                PresentationWorkflow.Success("Success", redirectUri, presentationDuringIssuance)
            } catch (_: Exception) {
                PresentationWorkflow.Success("Success")
            }
        } catch (e: ResponseException) {
            PresentationWorkflow.Error(e.response.status.toString() + " " + e.response.bodyAsText())
        } catch (e: Exception) {
            PresentationWorkflow.Error(e.message ?: "Could not submit presentation")
        }
    }

    fun putPresentableCredential(
        credRepresentative: String,
        credential: PresentableCredential,
    ) {
        val vc = credential.toValue()
        val d = this.stateData.getOrPut(credRepresentative) { Value.Object(mutableMapOf()) }
        val obj = d.asObject()!!.toMutableMap()
        obj.put("presentableCredential", vc)
        this.stateData.put(credRepresentative, Value.Object(obj))
    }

    fun putVerificationContent(
        credRepresentative: String,
        content: String,
    ) {
        val d = this.stateData.getOrPut(credRepresentative) { Value.Object(mutableMapOf()) }
        val obj = d.asObject()!!.toMutableMap()
        obj.put("verificationContent", Value.String(content))
        this.stateData.put(credRepresentative, Value.Object(obj))
    }
}

private fun NativeSigner.asCredentialSignatureCreator(): SignatureCreator =
    object : SignatureCreator {
        override fun alg(): String = this@asCredentialSignatureCreator.alg()

        override fun sign(bytes: ByteArray): ByteArray = this@asCredentialSignatureCreator.signBytes(bytes)
    }

sealed interface CredentialSelection {
    fun flattenCredentials(): List<VerifiableCredential>

    fun filterForRequestedLoa(requestedLoA: LoA): CredentialSelection

    fun doesVerifiableCredentialMatchLoa(
        credential: VerifiableCredential,
        requestedLoA: LoA,
    ): Boolean {
        val keyAssurance = credential.decodeMetadata()?.keyMaterial?.toKeyAssurance()
        return when (requestedLoA) {
            LoA.Low -> {
                keyAssurance in
                    listOf(
                        KeyAssurance.SoftwareLow,
                        KeyAssurance.HardwareMedium,
                        KeyAssurance.CloudHigh,
                        KeyAssurance.EmergencyHigh,
                    )
            }

            LoA.Medium -> {
                keyAssurance in
                    listOf(
                        KeyAssurance.HardwareMedium,
                        KeyAssurance.CloudHigh,
                        KeyAssurance.EmergencyHigh,
                    )
            }

            LoA.High -> {
                keyAssurance in
                    listOf(
                        KeyAssurance.EmergencyHigh,
                        KeyAssurance.CloudHigh,
                    )
            }
        }
    }

    data class ProximityCredentialSelection(
        val presentableCredentials: List<PresentableDocumentCandidates>,
    ) : CredentialSelection {
        override fun flattenCredentials(): List<VerifiableCredential> =
            this.presentableCredentials.flatten().map {
                it.credential
            }

        override fun filterForRequestedLoa(requestedLoA: LoA): CredentialSelection = this
    }

    data class DcqlCredentialSelection(
        val dcqlQuery: DcqlQuery,
        val purpose: String?,
        val dcqlSetOptions: CredentialSetOptionsKt,
    ) : CredentialSelection {
        override fun filterForRequestedLoa(requestedLoA: LoA): CredentialSelection =
            DcqlCredentialSelection(
                dcqlQuery,
                this.purpose,
                this.dcqlSetOptions.copy(
                    setOptions =
                        this.dcqlSetOptions.setOptions.map {
                            it.map {
                                it.copy(
                                    credentialOptions =
                                        it.credentialOptions.filter {
                                            doesVerifiableCredentialMatchLoa(
                                                it.selectedVerifiableCredential,
                                                requestedLoA,
                                            )
                                        },
                                )
                            }
                        },
                ),
            )

        override fun flattenCredentials(): List<VerifiableCredential> =
            this.dcqlSetOptions.setOptions
                .flatten()
                .map {
                    it.credentialOptions
                }.flatten()
                .map {
                    it.selectedVerifiableCredential
                }
    }
}

data class CredentialSetOptionsKt(
    val setOptions: List<List<SetOptionKt>>,
    val zkpOptions: ZkpOptions?,
) {
    data class SetOptionKt(
        val queryId: String,
        val credentialOptions: List<DisclosureKt>,
    ) {
        data class DisclosureKt(
            val selectedCredential: uniffi.kapun_dcql_rust.Credential,
            val selectedVerifiableCredential: VerifiableCredential,
        )
    }
}

data class ZkpOptions(
    val equalityProofClaims: List<ClaimsQuery>,
)
