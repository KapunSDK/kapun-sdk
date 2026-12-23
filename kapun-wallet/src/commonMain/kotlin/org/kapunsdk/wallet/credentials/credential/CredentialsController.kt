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

package org.kapunsdk.wallet.credentials.credential

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json.Default.parseToJsonElement
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.kapunsdk.credentials.models.credential.CredentialType
import org.kapunsdk.trust.revocation.RevocationCheck
import org.kapunsdk.wallet.credentials.ViewModelFactory
import org.kapunsdk.wallet.credentials.activity.ActivityRepository
import org.kapunsdk.wallet.credentials.identity.IdentityRepository
import org.kapunsdk.wallet.credentials.identity.IdentityUiModel
import org.kapunsdk.wallet.keyvalue.KeyValueEntry
import org.kapunsdk.wallet.keyvalue.KeyValueRepository
import org.koin.dsl.module
import kotlin.math.min

/** The public type identifiers Apple uses to decide whether a credential can answer a request. */
data class DigitalCredentialRegistration(
    val documentIdentifier: String,
    val mobileDocumentType: String? = null,
    val verifiableCredentialType: String? = null,
)

class CredentialsController private constructor(
    private val credentialsRepository: CredentialsRepository,
    private val deferredCredentialsRepository: DeferredCredentialsRepository,
    private val identityRepository: IdentityRepository,
    private val activityRepository: ActivityRepository,
    private val viewModelFactory: ViewModelFactory,
    private val keyValueRepository: KeyValueRepository,
    private val scope: CoroutineScope,
) {
    companion object {
        val koinModule =
            module {
                factory { (scope: CoroutineScope) ->
                    CredentialsController(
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

    private val asyncJobs = mutableMapOf<String, Job>()

    fun resetState() {
        asyncJobs.values.forEach { it.cancel() }
    }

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

    fun getPids() = identityRepository.getPids()

    fun getNonPids(withIssuerData: Boolean = true) = identityRepository.getNonPids(withIssuerData)

    fun getNonPidCount() = identityRepository.getNonPidCount()

    fun getDeferred() = deferredCredentialsRepository.getAll()

    fun getIdentityForTransactionId(transactionId: String) =
        deferredCredentialsRepository.getIdentityForTransactionId(transactionId)

    fun getDeferredForTransactionId(transactionId: String) =
        deferredCredentialsRepository.getForTransactionId(transactionId)

    val revocationCheck = RevocationCheck()

    fun getIdentityByName(identityName: String) =
        identityRepository
            .getByName(
                identityName,
            ).map { it?.let { viewModelFactory.getIdentityUiModel(it, revocationCheck) } }

    fun getIdentityByActivityId(activityId: Long) =
        identityRepository.getByActivityId(activityId)?.let { viewModelFactory.getIdentityUiModel(it, revocationCheck) }

    fun getAllIdentityUiModels() =
        identityRepository.getAllAsFlow().map {
            viewModelFactory.pruneIdentityCache(it.map { identity -> identity.name }.toSet())
            it.mapNotNull { identity ->
                viewModelFactory.getIdentityUiModel(identity, revocationCheck)
            }
        }

    fun getAllIdentityAndDeferredUiModels() =
        combine(
            deferredCredentialsRepository.getAllAsFlow().map { def ->
                def.map { defId ->
                    viewModelFactory.getIdentityUiModel(defId)
                }
            },
            identityRepository.getAllAsFlow().map {
                viewModelFactory.pruneIdentityCache(it.map { identity -> identity.name }.toSet())
                it.mapNotNull { identity ->
                    viewModelFactory.getIdentityUiModel(identity, revocationCheck)
                }
            },
        ) { deferredIds, issuedIds ->
            deferredIds + issuedIds
        }

    fun getAllCredentialsFlow() = credentialsRepository.getAllUnusedFlow()

    fun removeIdentityById(identityId: Long) {
        identityRepository.removeById(identityId)
    }

    fun removeIdentityByName(identityName: String) {
        identityRepository.removeByName(identityName)
    }

    fun getAllActivities() = activityRepository.getAllAsFlow()

    fun getActivityById(id: Long) = activityRepository.getById(id)

    fun setCredentialsLimit(number: Int?) {
        keyValueRepository.setFor(KeyValueEntry.MAX_CREDENTIALS, number?.toString())
    }

    fun anonymizeElement(element: JsonElement): JsonElement {
        return when (element) {
            is JsonArray -> {
                return JsonArray(
                    element.jsonArray.subList(fromIndex = 0, toIndex = min(element.jsonArray.size, 10)).map {
                        anonymizeElement(it)
                    },
                )
            }

            is JsonObject -> {
                return JsonObject(
                    element.jsonObject.mapValues {
                        anonymizeElement(it.value)
                    },
                )
            }

            JsonNull -> {
                JsonNull
            }

            else -> {
                val primitive = element.jsonPrimitive
                val value = element.jsonPrimitive.contentOrNull ?: primitive.toString()
                val first = value.firstOrNull()
                val last = value.lastOrNull()
                return if (value.count() <= 1) {
                    JsonPrimitive("$first")
                } else {
                    JsonPrimitive("$first****$last")
                }
            }
        }
    }

    suspend fun publishToDCApi(): List<JsonElement> {
        val myCredentialList = mutableListOf<JsonElement>()
        for (model in getAllIdentityUiModels().first()) {
            if (model !is IdentityUiModel.IdentityUiCredentialModel) continue
            val insertedFormats = mutableSetOf<CredentialType>()
            for (cred in model.credentials) {
                if (cred.credentialType in insertedFormats) continue
                val format =
                    when (cred.credentialType) {
                        CredentialType.SdJwt -> "dc+sd-jwt"
                        CredentialType.Mdoc -> "mso_mdoc"
                        CredentialType.BbsTermwise -> "bbs-termwise"
                        CredentialType.W3C_VCDM -> "vc+sd-jwt"
                        CredentialType.OpenBadge303 -> "ldp_vc"
                        CredentialType.Unknown -> continue
                    }
                val credential = model.getCredentialUiModelForSingle(cred, viewModelFactory)
                val payload = credential.jsonPayload ?: continue
                val claims = runCatching { parseToJsonElement(payload).jsonObject }.getOrNull() ?: continue
                insertedFormats.add(cred.credentialType)
                myCredentialList +=
                    buildJsonObject {
                        put("paths", anonymizeElement(JsonObject(claims - "vct")))
                        put("credential_format", format)
                        put("document_type", cred.docType)
                        // DCQL type constraints refer to credential types, not masked claim values.
                        val types =
                            when (cred.credentialType) {
                                CredentialType.BbsTermwise -> claims["http://www.w3.org/1999/02/22-rdf-syntax-ns#type"]
                                CredentialType.W3C_VCDM, CredentialType.OpenBadge303 -> claims["type"]
                                else -> null
                            }
                        if (types != null) {
                            val names = types as? JsonArray ?: listOf(types)
                            put("credential_types", JsonArray(names.filter { it is JsonPrimitive && it.isString }))
                        }
                        put("id", credential.id.toString())
                        put("title", model.title)
                        put("subtitle", model.subtitle)
                    }
            }
        }
        return myCredentialList
    }

    /** Returns the identifiers needed to register stored mdocs and SD-JWT VCs with iOS. */
    suspend fun getDigitalCredentialRegistrations(): List<DigitalCredentialRegistration> {
        val registrations = mutableListOf<DigitalCredentialRegistration>()
        for (model in getAllIdentityUiModels().first()) {
            if (model !is IdentityUiModel.IdentityUiCredentialModel) continue
            for (credential in model.credentials) {
                when (credential.credentialType) {
                    CredentialType.Mdoc -> {
                        if (credential.docType.isNotBlank()) {
                            registrations +=
                                DigitalCredentialRegistration(
                                    documentIdentifier = "${model.id}:${credential.id}",
                                    mobileDocumentType = credential.docType,
                                )
                        }
                    }

                    CredentialType.SdJwt -> {
                        val payload = model.getCredentialUiModelForSingle(credential, viewModelFactory).jsonPayload
                        val vct =
                            payload
                                ?.let { runCatching { parseToJsonElement(it).jsonObject }.getOrNull() }
                                ?.get("vct")
                                ?.jsonPrimitive
                                ?.contentOrNull
                        if (!vct.isNullOrBlank()) {
                            registrations +=
                                DigitalCredentialRegistration(
                                    documentIdentifier = "${model.id}:${credential.id}",
                                    verifiableCredentialType = vct,
                                )
                        }
                    }

                    else -> Unit
                }
            }
        }
        return registrations
    }

    fun getCredentialsLimit() =
        keyValueRepository
            .getForFlow(KeyValueEntry.MAX_CREDENTIALS)
            .map { it?.toIntOrNull() }
            .stateIn(scope, SharingStarted.WhileSubscribed(), null)
}
