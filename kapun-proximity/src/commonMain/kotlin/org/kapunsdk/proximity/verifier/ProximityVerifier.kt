/* Copyright 2024 Ubique Innovation AG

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
package org.kapunsdk.proximity.verifier

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import org.kapunsdk.proximity.ProximityError
import org.kapunsdk.proximity.ProximityProcessEvent
import org.kapunsdk.proximity.ProximityProtocol
import org.kapunsdk.proximity.ble.ProximityBleOptions
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.proximity.documents.DocumentRequester
import org.kapunsdk.proximity.protocol.EngagementBuilder
import org.kapunsdk.proximity.protocol.TransportProtocol
import org.kapunsdk.proximity.protocol.mdl.MdlCoseKey
import org.kapunsdk.proximity.protocol.mdl.MdlEngagement
import org.kapunsdk.proximity.protocol.mdl.MdlEngagementBuilder
import org.kapunsdk.proximity.protocol.mdl.MdlSessionData
import org.kapunsdk.proximity.protocol.mdl.MdlSessionEstablishment
import org.kapunsdk.proximity.protocol.mdl.MdlTransportProtocol
import org.kapunsdk.proximity.protocol.mdl.MdlTransportProtocolExtensions
import org.kapunsdk.proximity.protocol.openid4vp.OpenId4VpEngagementBuilder
import org.kapunsdk.proximity.protocol.openid4vp.OpenId4VpTransportProtocol
import org.kapunsdk.proximity.util.ProximityMdlUtils
import org.kapunsdk.proximity.util.logPayloadDebug
import org.kapunsdk.util.extensions.json
import org.kapunsdk.util.extensions.toCbor
import org.kapunsdk.util.log.Logger
import uniffi.kapun_crypto_rust.EphemeralKey
import uniffi.kapun_crypto_rust.KeyType
import uniffi.kapun_crypto_rust.Role
import uniffi.kapun_crypto_rust.SessionCipher
import uniffi.kapun_crypto_rust.base64UrlEncode
import uniffi.kapun_util_rust.Value
import uniffi.kapun_util_rust.encodeCbor
import kotlin.uuid.Uuid

/**
 * @param T The type of the verification result, which is returned by the [documentRequester] in its [DocumentRequester.verifySubmittedDocuments] method
 */
class ProximityVerifier<T> private constructor(
    private val protocol: ProximityProtocol,
    private val scope: CoroutineScope,
    private val engagementBuilder: EngagementBuilder?,
    private val transportProtocol: TransportProtocol,
    private val documentRequester: DocumentRequester<T>,
    private var sessionCipher: SessionCipher? = null,
    private var isDcApi: Boolean = true,
    private val readerKey: Value? = null,
    /** Stable identifier for this created verifier process. */
    val processId: Uuid = Uuid.random(),
) {
    private val operationJob = SupervisorJob(scope.coroutineContext[Job])
    private val operationScope = CoroutineScope(scope.coroutineContext + operationJob)

    companion object {
        private const val TAG = "ProximityVerifier"

        fun <T> createReverse(
            protocol: ProximityProtocol,
            scope: CoroutineScope,
            verifierName: String,
            requester: DocumentRequester<T>,
            serviceUuid: String,
            preferDcApi: Boolean = true,
            peripheralServerUuid: String? = null,
            keyType: KeyType = KeyType.ED25519,
            bleOptions: ProximityBleOptions = ProximityBleOptions.Default,
            enableL2cap: Boolean = true,
        ): ProximityVerifier<T> {
            val publicKey = EphemeralKey(Role.SK_READER, keyType)
            return when (protocol) {
                ProximityProtocol.MDL -> {
                    val coseKey = MdlCoseKey.fromPublicKeyBytes(publicKey.publicKey(), keyType)
                    val coseKeyEncoded = encodeCbor(coseKey)

                    val transportProtocol =
                        MdlTransportProtocol(
                            TransportProtocol.Role.VERIFIER,
                            Uuid.parse(serviceUuid),
                            peripheralServerUuid?.let { Uuid.parse(it) },
                            publicKey,
                            options = bleOptions,
                            enableL2cap = enableL2cap,
                            isEngagementPresenter = true,
                        )
                    val engagementBuilder =
                        MdlEngagementBuilder(
                            "",
                            coseKeyEncoded,
                            Uuid.parse(serviceUuid),
                            peripheralServerUuid?.let { Uuid.parse(it) },
                            true,
                            transportProtocol.peripheralServerModeTransportProtocol != null,
                            capabilities = ProximityMdlUtils.defaultDcApiCapabilities(),
                        )
                    ProximityVerifier(
                        protocol,
                        scope,
                        engagementBuilder,
                        transportProtocol,
                        requester,
                        readerKey = coseKey,
                        isDcApi = preferDcApi,
                    )
                }

                ProximityProtocol.OPENID4VP -> {
                    val serviceUuid = Uuid.random()
                    val engagementBuilder =
                        OpenId4VpEngagementBuilder(verifierName, base64UrlEncode(publicKey.publicKey()), serviceUuid)
                    val transportProtocol =
                        OpenId4VpTransportProtocol(
                            TransportProtocol.Role.VERIFIER,
                            serviceUuid,
                            requester,
                        )
                    ProximityVerifier(protocol, scope, engagementBuilder, transportProtocol, requester)
                }
            }
        }

        fun <T> create(
            protocol: ProximityProtocol,
            scope: CoroutineScope,
            verifierName: String,
            requester: DocumentRequester<T>,
            qrcodeData: String? = null,
            preferDcApi: Boolean = true,
            keyType: KeyType = KeyType.ED25519,
            bleOptions: ProximityBleOptions = ProximityBleOptions.Default,
        ): ProximityVerifier<T>? {
            val publicKey = EphemeralKey(Role.SK_READER, keyType)
            return when (protocol) {
                ProximityProtocol.MDL -> {
                    val coseKey = MdlCoseKey.fromPublicKeyBytes(publicKey.publicKey(), keyType)
                    val engagementData = qrcodeData ?: return null
                    val deviceEngagement = MdlEngagement.fromQrCode(engagementData)
                    val transportProtocol =
                        MdlTransportProtocol(
                            TransportProtocol.Role.VERIFIER,
                            deviceEngagement?.centralClientUuid,
                            deviceEngagement?.peripheralServerUuid,
                            publicKey,
                            options = bleOptions,
                            l2capPsm = deviceEngagement?.l2capPsm,
                            isEngagementPresenter = false,
                        )
                    ProximityVerifier(
                        protocol,
                        scope,
                        deviceEngagement,
                        transportProtocol,
                        requester,
                        readerKey = coseKey,
                        isDcApi = preferDcApi,
                    )
                }

                ProximityProtocol.OPENID4VP -> {
                    val serviceUuid = Uuid.random()
                    val engagementBuilder =
                        OpenId4VpEngagementBuilder(verifierName, base64UrlEncode(publicKey.publicKey()), serviceUuid)
                    val transportProtocol =
                        OpenId4VpTransportProtocol(
                            TransportProtocol.Role.VERIFIER,
                            serviceUuid,
                            requester,
                        )
                    ProximityVerifier(protocol, scope, engagementBuilder, transportProtocol, requester)
                }
            }
        }

        @OptIn(DelicateCoroutinesApi::class)
        fun <T> create(
            protocol: ProximityProtocol,
            verifierName: String,
            requester: DocumentRequester<T>,
        ): ProximityVerifier<T>? = create(protocol, GlobalScope, verifierName, requester)
    }

    @kotlin.concurrent.Volatile
    private var responseReceived = false

    private val verifierStateMutable = MutableStateFlow<ProximityVerifierState>(ProximityVerifierState.Initial)
    val verifierState = verifierStateMutable.asStateFlow()

    /** Verifier state events tagged with [processId]. */
    val events = verifierStateMutable.map { state -> ProximityProcessEvent(processId, state) }

    init {
        transportProtocol.setListener(
            object : TransportProtocol.Listener {
                override fun onConnecting() {
                    publishState(ProximityVerifierState.Connecting)
                }

                override fun onConnected() {
                    if (!publishState(ProximityVerifierState.Connected)) {
                        return
                    }

                    if (protocol == ProximityProtocol.MDL) {
                        // We don't have a device engagement yet so wait for the first package
                        // from the wallet
                        when (engagementBuilder) {
                            is MdlEngagementBuilder -> {
                                return
                            }

                            is MdlEngagement -> {
                                sessionCipher =
                                    (transportProtocol as MdlTransportProtocolExtensions).getSessionCipher(
                                        engagementBuilder.originalData,
                                        encodeCbor(readerKey.toCbor()),
                                        engagementBuilder.coseKey,
                                    )
                                requestDocument()
                            }
                        }
                    }
                }

                override fun onDisconnected() {
                    if (responseReceived) {
                        // The wallet closes the channel after our status 20. The response is already
                        // here, so let the running verification publish its result.
                        Logger(TAG).debug("Wallet closed the session after delivering its response")
                        return
                    }
                    cancelPendingOperations()
                    publishState(ProximityVerifierState.Disconnected)
                }

                override fun onMessageReceived() {
                    val message = transportProtocol.getMessage()
                    if (message != null) {
                        processMessageReceived(message)
                    } else {
                        cancelPendingOperations()
                        publishState(
                            ProximityVerifierState.Error(ProximityError.InvalidData("Received message is null")),
                        )
                    }
                }

                override fun onTransportSpecificSessionTermination() {
                }

                override fun onError(error: ProximityError) {
                    cancelPendingOperations()
                    publishState(ProximityVerifierState.Error(error))
                }
            },
        )
    }

    fun requestDocument() {
        if (verifierStateMutable.value.isTerminal()) {
            return
        }
        Logger(TAG).debug("requestDocument: building document request")
        operationScope.launch {
            try {
                // The session transcript is needed to derive origin
                val sessionTranscript =
                    (transportProtocol as MdlTransportProtocolExtensions).sessionTranscript ?: run {
                        publishState(
                            ProximityVerifierState.Error(
                                ProximityError.InvalidData("failed to get session transcript"),
                            ),
                        )
                        return@launch
                    }
                val origin = ProximityMdlUtils.buildIsoOriginFromSessionTranscript(sessionTranscript)
                Logger(TAG).debug("requestDocument: calling document requester")
                val documentRequest = documentRequester.createDocumentRequest(origin)
                Logger(TAG).debug("requestDocument: document request created type=${documentRequest::class.simpleName}")
                when (documentRequest) {
                    is DocumentRequest.Mdl -> {
                        isDcApi = false
                    }

                    is DocumentRequest.OpenId4Vp -> {
                        isDcApi = true
                        // convert our custom class to the DC-API object
                        val dcRequest = documentRequest.asDcRequest()
                        val serializedDcRequest = json.encodeToString(dcRequest)
                        val currentCipher =
                            sessionCipher ?: run {
                                publishState(
                                    ProximityVerifierState.Error(ProximityError.InvalidData("no session cipher")),
                                )
                                return@launch
                            }
                        readerKey ?: run {
                            publishState(ProximityVerifierState.Error(ProximityError.InvalidData("reader key is null")))
                            return@launch
                        }
                        val encryptedData =
                            currentCipher.encrypt(serializedDcRequest.encodeToByteArray()) ?: run {
                                publishState(
                                    ProximityVerifierState.Error(ProximityError.InvalidData("failed to encrypt data")),
                                )
                                return@launch
                            }
                        val readerKeyTagged = (24 to encodeCbor(readerKey.toCbor())).toCbor()
                        // In the session establishment data package, we need to transmit the other part of the key (ours)
                        val sessionEstablishment = MdlSessionEstablishment(readerKeyTagged, encryptedData, true)
                        Logger(
                            TAG,
                        ).debug(
                            "requestDocument: sending session establishment, plaintextBytes=${serializedDcRequest.length}",
                        )
                        transportProtocol.sendMessage(sessionEstablishment.asCbor())
                        Logger(TAG).debug("requestDocument: session establishment sent")
                        publishState(ProximityVerifierState.AwaitingDocuments)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger(TAG).error("requestDocument failed: ${e::class.simpleName}: ${e.message}")
                throw e
            }
        }
    }

    @Throws(Exception::class)
    fun startEngagement() {
        if (!publishState(ProximityVerifierState.PreparingEngagement)) {
            return
        }

        if (transportProtocol.isConnected) {
            publishState(ProximityVerifierState.Error(ProximityError.InvalidState("Verifier is already connected")))
            return
        }

        Logger(TAG).debug("startEngagement: protocol=$protocol")
        operationScope.launch(Dispatchers.IO) {
            when (protocol) {
                ProximityProtocol.MDL, ProximityProtocol.OPENID4VP -> {
                    if (protocol == ProximityProtocol.MDL) {
                        val psm = (transportProtocol as? MdlTransportProtocol)?.prepareL2capPsm()
                        (engagementBuilder as? MdlEngagementBuilder)?.l2capPsm = psm
                    }
                    transportProtocol.connect()
                    val qrCodeData = engagementBuilder!!.createQrCodeForEngagement()
                    val l2capPsm = (engagementBuilder as? MdlEngagementBuilder)?.l2capPsm
                    Logger(
                        TAG,
                    ).debug("startEngagement: QR ready, qrChars=${qrCodeData.length} l2capPsm=${l2capPsm ?: "none"}")
                    publishState(ProximityVerifierState.ReadyForEngagement(qrCodeData))
                }
            }
        }
    }

    fun disconnect() {
        Logger(TAG).debug("disconnect() was called")
        cancelPendingOperations()
        transportProtocol.disconnect()
        publishState(ProximityVerifierState.Disconnected)
    }

    fun reset() {
        Logger(TAG).debug("reset() was called")
        disconnect()
        responseReceived = false
        verifierStateMutable.update { ProximityVerifierState.Initial }
    }

    fun connect() {
        if (!publishState(ProximityVerifierState.Connecting)) {
            return
        }
        Logger(TAG).debug("connect: starting transport")
        operationScope.launch(Dispatchers.IO) {
            transportProtocol.connect()
        }
    }

    private fun processMessageReceived(message: ByteArray) {
        if (verifierStateMutable.value.isTerminal()) {
            return
        }
        operationScope.launch(Dispatchers.IO) {
            when (protocol) {
                ProximityProtocol.MDL -> {
                    Logger(TAG).debug("Processing message of size ${message.size}")
                    logPayloadDebug("Verifier received MDL payload", message)
                    // if we don't yet have a session cipher, but we received a message, we are
                    // probably in the reverse engagement flow, so try parse a DeviceEngagement
                    if (sessionCipher == null) {
                        val engagementData =
                            MdlEngagement.fromCbor(message) ?: run {
                                Logger(TAG).debug("First data package needs to be MdlEngagement for reverse engagement")
                                disconnect()
                                return@launch
                            }
                        sessionCipher =
                            (transportProtocol as MdlTransportProtocolExtensions).getSessionCipher(
                                engagementData.originalData,
                                encodeCbor(readerKey.toCbor()),
                                engagementData.coseKey,
                            )
                        if (sessionCipher == null) {
                            Logger(TAG).error("Failed to derive session cipher from reverse engagement")
                            publishState(
                                ProximityVerifierState.Error(
                                    ProximityError.InvalidData(
                                        "Failed to derive session cipher from received engagement",
                                    ),
                                ),
                            )
                            disconnect()
                            return@launch
                        }
                        requestDocument()
                        return@launch
                    }
                    val sessionData =
                        MdlSessionData.fromCbor(message) ?: run {
                            Logger(TAG).debug("Unable to create MdlSessionData")
                            disconnect()
                            return@launch
                        }
                    if (sessionData.status != null) {
                        val reason = TerminationReason.fromCode(sessionData.status)
                        Logger(
                            TAG,
                        ).debug(
                            "processMessageReceived status=${sessionData.status} reson: $reason, disconnecting, sessionData=$sessionData",
                        )
                        publishState(ProximityVerifierState.Terminated(reason))
                        disconnect()
                        return@launch
                    }
                    val encryptedPayload =
                        sessionData.data ?: run {
                            Logger(TAG).debug("processMessageReceived data is null, disconnecting")
                            publishState(
                                ProximityVerifierState.Error(ProximityError.InvalidData("Received empty session data")),
                            )
                            disconnect()
                            return@launch
                        }
                    Logger(TAG).debug("decrypt started: encryptedBytes=${encryptedPayload.size}")
                    when (
                        val result =
                            ProximityMdlUtils.decryptAndValidatePayload(
                                encryptedPayload,
                                sessionData.shaSum,
                                sessionCipher,
                            )
                    ) {
                        is ProximityMdlUtils.PayloadDecryptResult.Success -> {
                            val data = result.data
                            Logger(TAG).debug("decrypt done: plaintextBytes=${data.size}")
                            endSessionAfterResponse()
                            if (isDcApi) {
                                // data should be the dcql response
                                Logger(TAG).debug("verification started: dcApi=true")
                                val response = documentRequester.verifySubmittedDocuments(data)
                                Logger(TAG).debug("verification done")
                                publishState(ProximityVerifierState.VerificationResult(response))
                            } else {
                                // handle mdl device response
                                publishState(
                                    ProximityVerifierState.Error(
                                        ProximityError.InvalidState("mdl not yet implemented"),
                                    ),
                                )
                            }
                        }

                        is ProximityMdlUtils.PayloadDecryptResult.Failure -> {
                            Logger(TAG).debug("processMessageReceived ${result.debugMessage}, disconnecting")
                            val errorMessage =
                                when (result.type) {
                                    ProximityMdlUtils.PayloadDecryptFailureType.SHA_MISMATCH -> {
                                        "MDL payload hash mismatch"
                                    }

                                    ProximityMdlUtils.PayloadDecryptFailureType.MISSING_CIPHER -> {
                                        "Missing session cipher"
                                    }

                                    ProximityMdlUtils.PayloadDecryptFailureType.DECRYPT_FAILED -> {
                                        "Failed to decrypt session data"
                                    }
                                }
                            publishState(ProximityVerifierState.Error(ProximityError.InvalidData(errorMessage)))
                            disconnect()
                            return@launch
                        }
                    }
                }

                ProximityProtocol.OPENID4VP -> {
                    when (val current = verifierStateMutable.value) {
                        is ProximityVerifierState.Connected -> {
                            publishState(ProximityVerifierState.AwaitingDocuments)
                        }

                        is ProximityVerifierState.AwaitingDocuments -> {
                            Logger(TAG).debug("verification started: protocol=OPENID4VP bytes=${message.size}")
                            val verificationResult = documentRequester.verifySubmittedDocuments(message)
                            Logger(TAG).debug("verification done")
                            publishState(ProximityVerifierState.VerificationResult(verificationResult))
                        }

                        else -> {
                            publishState(
                                ProximityVerifierState.Error(
                                    ProximityError.InvalidState("Received message in unexpected state: $current"),
                                ),
                            )
                        }
                    }
                }
            }
        }
    }

    /**
     * Tells the wallet that its response arrived, so it can close the channel.
     *
     * L2CAP has no transport-specific termination message, so ISO 18013-5 `SessionData` status 20 is
     * the only signal. Without it the wallet cannot tell when it is safe to close, and a close before
     * the data has left the wallet loses the response. GATT sessions keep their existing termination.
     */
    private fun endSessionAfterResponse() {
        responseReceived = true
        val mdlTransport = transportProtocol as? MdlTransportProtocol ?: return
        if (!mdlTransport.hasUsedL2cap()) return
        mdlTransport.markSessionCompleted()
        runCatching {
            transportProtocol.sendMessage(MdlSessionData.encodeStatus(TerminationReason.SESSION_TERMINATION.code), null)
            Logger(TAG).debug("Sent session termination (status 20) after receiving the response")
        }.onFailure { error ->
            Logger(TAG).warn("Unable to send session termination: ${error.message}")
        }
    }

    private fun cancelPendingOperations() {
        operationJob.cancelChildren()
    }

    private fun publishState(nextState: ProximityVerifierState): Boolean {
        while (true) {
            val currentState = verifierStateMutable.value
            if (currentState.isTerminal()) {
                return false
            }
            if (verifierStateMutable.compareAndSet(currentState, nextState)) {
                return true
            }
        }
    }

    private fun ProximityVerifierState.isTerminal(): Boolean =
        this is ProximityVerifierState.Terminated ||
            this is ProximityVerifierState.Disconnected ||
            this is ProximityVerifierState.Error ||
            this is ProximityVerifierState.VerificationResult<*>
}
