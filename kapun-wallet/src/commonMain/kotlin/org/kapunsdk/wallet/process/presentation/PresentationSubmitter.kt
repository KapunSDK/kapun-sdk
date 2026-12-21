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

import io.ktor.client.plugins.ResponseException
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.bodyAsText
import io.ktor.http.parameters
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.kapunsdk.util.extensions.asObject
import org.kapunsdk.wallet.process.legacy.presentation.PresentationWorkflow
import org.kapunsdk.util.Value

internal object PresentationSubmitter {
    suspend fun submit(
        context: PresentationContext.Oid4Vp,
        response: Value,
    ): PresentationWorkflow =
        when (context) {
            is PresentationContext.ProximityOid4Vp -> {
                PresentationWorkflow.ProximitySuccess(Json.encodeToString(response).encodeToByteArray())
            }

            is PresentationContext.Remote -> {
                if (context.request.isDcApi) {
                    PresentationWorkflow.DcApiSuccess(response)
                } else {
                    post(context, response)
                }
            }
        }

    private suspend fun post(
        context: PresentationContext.Remote,
        response: Value,
    ): PresentationWorkflow {
        val uri = requireNotNull(context.request.responseUri) { "no response uri" }
        val form =
            parameters {
                for ((key, value) in response.asObject().orEmpty()) {
                    append(key, if (value is Value.String) value.v1 else Json.encodeToString(value))
                }
            }
        val result =
            try {
                context.client.submitForm(url = uri, formParameters = form)
            } catch (e: ResponseException) {
                return PresentationWorkflow.Error("${e.response.status} ${e.response.bodyAsText()}")
            }
        // A successful direct post may have no response body.
        val body = result.bodyAsText()
        val fields = runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull()
        return PresentationWorkflow.Success(
            "Success",
            redirectUri = (fields?.get("redirect_uri") as? JsonPrimitive)?.contentOrNull,
            presentationDuringIssuanceSession =
                (fields?.get("presentation_during_issuance_session") as? JsonPrimitive)?.contentOrNull,
        )
    }
}
