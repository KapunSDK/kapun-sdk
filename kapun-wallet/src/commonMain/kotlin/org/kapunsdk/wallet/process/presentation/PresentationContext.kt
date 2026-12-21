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
import kotlinx.serialization.json.Json
import org.kapunsdk.presentation.request.PresentationRequest
import org.kapunsdk.proximity.documents.DocumentRequest
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.crypto.parseEncodedJwtPayload
import org.kapunsdk.util.Value
import org.kapunsdk.wallet.PresentationMetadata

internal sealed interface PresentationContext {
    // The two public proximity setters can be called in either order.
    class AwaitingRequest(
        val transcript: Value? = null,
    ) : PresentationContext

    class ProximityMdoc(
        val document: DocumentRequest.Mdl,
        val transcript: Value?,
    ) : PresentationContext

    sealed interface Oid4Vp : PresentationContext {
        val request: Oid4VpRequest
        val origin: String?
    }

    class ProximityOid4Vp(
        val document: DocumentRequest.OpenId4Vp,
    ) : Oid4Vp {
        override val origin = document.origin
        override val request = Oid4VpRequest.fromProximity(document.parJwt)
    }

    class Remote(
        val metadata: PresentationMetadata,
        val client: HttpClient,
        override val origin: String? = null,
        val useLegacyVpToken: Boolean = false,
        val zkpDeviceBindingType: String = "SIGMA",
    ) : Oid4Vp {
        override val request = Oid4VpRequest(metadata.authorizationRequest)
    }
}

internal class Oid4VpRequest(
    val raw: Value,
) {
    private val versioned =
        requireNotNull(PresentationRequest.detectProtocolVersionAndParse(raw)) {
            "Unsupported presentation request"
        }

    val version = versioned.version
    val responseMode = raw["response_mode"].asString()
    val responseUri = raw["response_uri"].asString()
    val clientMetadata = raw["client_metadata"]
    val state = raw["state"].asString()
    val isDcApi = responseMode == "dc_api" || responseMode == "dc_api.jwt"

    // The version parser supplies defaults for these fields. Keep the verifier's wire values
    // for signing and distinguish an absent response_mode from an explicit direct_post.jwt.
    val parsed =
        versioned.request.copy(
            nonce = raw["nonce"].asString() ?: versioned.request.nonce,
            responseMode = responseMode ?: versioned.request.responseMode,
        )

    companion object {
        fun fromProximity(parJwt: String): Oid4VpRequest {
            val payload =
                if (parJwt.trimStart().startsWith("{")) {
                    parJwt
                } else {
                    requireNotNull(parseEncodedJwtPayload(parJwt)) { "Invalid proximity authorization request" }
                }
            return Oid4VpRequest(Json.decodeFromString<Value>(payload))
        }
    }
}
