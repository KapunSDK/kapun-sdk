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

import org.kapunsdk.proximity.ProximityError

sealed interface ProximityVerifierState {
    /** Initial state */
    data object Initial : ProximityVerifierState

    /** The proximity engagement data is being loaded */
    data object PreparingEngagement : ProximityVerifierState

    /** The verifier is ready for engagement */
    data class ReadyForEngagement(
        val qrCodeData: String,
    ) : ProximityVerifierState

    /** A wallet has engaged and is connecting to this verifier */
    data object Connecting : ProximityVerifierState

    /** A wallet has successfully connected to this verifier */
    data object Connected : ProximityVerifierState

    /** The verifier is sending the document request to the wallet and is waiting for its documents */
    data object AwaitingDocuments : ProximityVerifierState

    /** The verifier has received the requested documents and verified them */
    data class VerificationResult<T>(
        val result: T,
    ) : ProximityVerifierState

    /**
     * The wallet ended the session before sending a response, e.g. because the holder declined.
     * [TerminationReason.SESSION_TERMINATION] is the regular ISO way of doing that.
     */
    data class Terminated(
        val reason: TerminationReason,
    ) : ProximityVerifierState

    /** The connection with the wallet has been closed */
    data object Disconnected : ProximityVerifierState

    /** An error has occured during the proximity verification */
    data class Error(
        val error: ProximityError,
    ) : ProximityVerifierState
}

/**
 * `SessionData.status` values as defined by ISO/IEC 18013-5.
 *
 * These are the session-level codes only. They must not be confused with the `DeviceResponse.status`
 * codes (0 OK, 10 general error, 11 CBOR decoding error, 12 CBOR validation error), which are a
 * separate table and travel inside the encrypted response.
 */
enum class TerminationReason(
    val code: Long,
) {
    /** 10: Error, session encryption. */
    SESSION_ENCRYPTION_ERROR(10),

    /** 11: Error, CBOR decoding. */
    CBOR_DECODING_ERROR(11),

    /** 20: Session termination. Regular end of a session, sent by either party. */
    SESSION_TERMINATION(20),

    /**
     * 21: Not an ISO value. Kapun wallets before 1.1.0 sent it when the holder declined.
     * Only recognised on receipt so verifiers keep working with older wallets; never sent.
     */
    LEGACY_REQUEST_REJECTED(21),

    UNKNOWN(-1),
    ;

    companion object {
        fun fromCode(code: Long): TerminationReason = values().firstOrNull { it.code == code } ?: UNKNOWN
    }
}
