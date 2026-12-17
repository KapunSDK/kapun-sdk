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

package org.kapunsdk.wallet.credentials

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.*
import org.kapunsdk.credentials.models.credential.CredentialMetadata
import org.kapunsdk.credentials.models.credential.CredentialModel
import org.kapunsdk.credentials.models.credential.CredentialType
import org.kapunsdk.credentials.models.identity.DeferredIdentity
import org.kapunsdk.credentials.models.identity.IdentityModel
import org.kapunsdk.credentials.models.metadata.KeyAssurance
import org.kapunsdk.toReadableString
import org.kapunsdk.trust.revocation.RevocationCheck
import org.kapunsdk.util.extensions.asObject
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.util.extensions.jsonObjectOrNull
import org.kapunsdk.util.extensions.jsonPrimitiveOrNull
import org.kapunsdk.util.log.Logger
import org.kapunsdk.visualization.layout.LayoutData
import org.kapunsdk.visualization.layout.LayoutType
import org.kapunsdk.visualization.layout.deferredCard
import org.kapunsdk.visualization.oca.OcaType
import org.kapunsdk.visualization.oca.model.OcaBundleJson
import org.kapunsdk.visualization.oca.model.content.AttributeType
import org.kapunsdk.visualization.oca.processing.AttributeValue
import org.kapunsdk.visualization.oca.processing.OcaProcessor
import org.kapunsdk.visualization.oca.processing.ProcessedAttribute
import org.kapunsdk.wallet.credentials.activity.ActivityRepository
import org.kapunsdk.wallet.credentials.credential.CredentialUiModel
import org.kapunsdk.wallet.credentials.identity.IdentityUiModel
import org.kapunsdk.wallet.credentials.mapping.FallbackIdentityMapper
import org.kapunsdk.wallet.credentials.mapping.OcaIdentityMapper
import org.kapunsdk.wallet.credentials.mapping.defaults.OcaBundleFactory
import org.kapunsdk.wallet.credentials.metadata.getPublicKey
import org.kapunsdk.wallet.credentials.metadata.toKeyAssurance
import org.kapunsdk.wallet.credentials.oca.OcaRepository
import org.kapunsdk.wallet.credentials.presentation.CredentialSelectionUiModel
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.process.presentation.ZkpOptions
import org.kapunsdk.wallet.resources.StringResourceProvider
import org.koin.core.module.dsl.factoryOf
import org.koin.dsl.module
import uniffi.kapun_credential_core_rust.VerifiableCredential
import uniffi.kapun_dcql_rust.Credential
import uniffi.kapun_dcql_rust.CredentialQuery
import uniffi.kapun_dcql_rust.getRequestedAttributes
import uniffi.kapun_presentation_rust.PresentableCredential
import uniffi.kapun_wallet_rust.*
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

class ViewModelFactory private constructor(
    private val activityRepository: org.kapunsdk.wallet.credentials.activity.ActivityRepository,
    private val ocaRepository: org.kapunsdk.wallet.credentials.oca.OcaRepository,
    private val ocaIdentityMapper: org.kapunsdk.wallet.credentials.mapping.OcaIdentityMapper,
    private val fallbackIdentityMapper: org.kapunsdk.wallet.credentials.mapping.FallbackIdentityMapper,
    private val json: Json,
    private val stringResourceProvider: StringResourceProvider,
) {
    companion object {
        private const val MAX_PRESENTATION_CACHE_ENTRIES = 64
        private val inMemoryCache = LinkedHashMap<String, org.kapunsdk.wallet.credentials.identity.IdentityUiModel?>()

        val koinModule =
            module {
                factoryOf(::ViewModelFactory)
            }
    }

    fun pruneIdentityCache(validIdentityNames: Set<String>) {
        inMemoryCache.keys.retainAll(validIdentityNames)
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun getCredentialViewModel(
        credential: CredentialModel,
        frostBlob: String?,
    ): org.kapunsdk.wallet.credentials.credential.CredentialUiModel {
        val publicKey =
            credential.metadata.keyMaterial
                .getPublicKey(frostBlob)
                ?.let { Base64.encode(it) }
        val formatDetails =
            WalletCredentialFormatRegistry.inspect(
                credential.metadata.credentialType.name,
                credential.payload,
            )
        val iat = formatDetails?.issuedAtEpochSeconds
        val exp = formatDetails?.expiresAtEpochSeconds
        val jsonPayload = formatDetails?.claimsJson.orEmpty()
        val signatureVerified = formatDetails?.signatureValid

        return CredentialUiModel(
            id = credential.id,
            type = credential.metadata.credentialType,
            storage = credential.metadata.keyMaterial.storage,
            keyMaterialType = credential.metadata.keyMaterial.type,
            publicKey = publicKey,
            uuid = credential.name,
            issuedAt = iat,
            expiresAt = exp,
            isUsed = credential.isUsed,
            jsonPayload = jsonPayload,
            originalPayload = credential.payload,
            signatureVerified = signatureVerified,
        )
    }

    fun getIdentityUiModel(
        deferred: DeferredIdentity,
        card: LayoutData.Card = getDeferredCard(deferred.identityName),
    ): IdentityUiModel =
        IdentityUiModel.IdentityUiDeferredModel(
            deferred.id,
            deferred.identityName,
            false,
            deferred.transactionId,
            deferred.docType,
            card = card,
            frostBlob = null,
            credentialUiModel = emptyList(),
        )

    // TODO: We need to also do this for mdoc only schemas
    // TODO: What about EAAs? How do we represent them? We should still use something like IdentityUiModel to combine them, but something less "personal identity" based
    fun getIdentityUiModel(
        identity: IdentityModel,
        revocationCheck: RevocationCheck? = null,
    ): IdentityUiModel? {
        inMemoryCache[identity.name]?.let {
            if (it.credentials.size == identity.credentials.size) {
                return it
            }
            val activities = activityRepository.getActivities(identity.credentials.map { it.id })
            val updated =
                when (it) {
                    is IdentityUiModel.IdentityUiCredentialModel -> {
                        it.copy(
                            name = identity.name,
                            credentials = identity.credentials,
                            activities = activities,
                            frostBlob = identity.frostBlob,
                            credentialUiModel = emptyList(),
                        )
                    }

                    is IdentityUiModel.IdentityUiDeferredModel -> {
                        it.copy(
                            name = identity.name,
                            credentials = identity.credentials,
                            activities = activities,
                            frostBlob = identity.frostBlob,
                            credentialUiModel = emptyList(),
                        )
                    }
                }
            inMemoryCache[identity.name] = updated
            trimPresentationCache()
            return updated
        }
        val activities = activityRepository.getActivities(identity.credentials.map { it.id })

        val credentialAndInspection =
            identity.credentials.firstNotNullOfOrNull { candidate ->
                WalletCredentialFormatRegistry
                    .inspect(candidate.metadata.credentialType.name, candidate.payload)
                    ?.let { candidate to it }
            } ?: return null
        val (credential, inspection) = credentialAndInspection
        val jsonContent = inspection.claimsJson ?: return null
        var isRevoked = false
        if (revocationCheck != null) {
            val usableCredentials = identity.credentials.filter { !it.isUsed }
            for (c in usableCredentials) {
                val newContent =
                    WalletCredentialFormatRegistry
                        .inspect(c.metadata.credentialType.name, c.payload)
                        ?.claimsJson ?: continue
                val jsonElement = json.parseToJsonElement(newContent)
                val url =
                    jsonElement.jsonObject["status"]
                        ?.jsonObjectOrNull()
                        ?.get(
                            "status_list",
                        )?.jsonObjectOrNull()
                        ?.get("uri")
                        ?.jsonPrimitiveOrNull()
                        ?.contentOrNull
                val index =
                    jsonElement.jsonObject["status"]
                        ?.jsonObjectOrNull()
                        ?.get(
                            "status_list",
                        )?.jsonObjectOrNull()
                        ?.get("idx")
                        ?.jsonPrimitiveOrNull()
                        ?.longOrNull
                if (url != null && index != null) {
                    // TODO: this should not be run blocking
                    isRevoked = isRevoked || runBlocking { revocationCheck.check(url, index.toInt()) }
                }
            }
        }

        try {
            val ocaType =
                inspection.ocaUrl?.let { OcaType.Reference(it) }
                    ?: inspection.documentType?.let { documentType ->
                        OcaBundleFactory.getBuiltInOcaType(documentType)
                            ?: OcaType.BuiltIn.FromMetadata("metadata://$documentType")
                    }
            val imageOverrides =
                inspection.previewImage
                    ?.let { image ->
                        mapOf(
                            "~credentialImage" to
                                AttributeValue.Image(
                                    value = image.bytes,
                                    format = image.mediaType,
                                ),
                        )
                    }.orEmpty()
            val uiModel =
                ocaType?.let {
                    ocaIdentityMapper.mapIdentity(
                        ocaRepository = ocaRepository,
                        it,
                        identity,
                        jsonContent,
                        activities,
                        identity.credentials,
                        attributeValueOverrides = imageOverrides,
                    )
                } ?: fallbackIdentityMapper.mapIdentity(
                    identity,
                    jsonContent,
                    activities,
                    identity.credentials,
                )
            val newModel = uiModel?.copy(isRevoked = isRevoked)
            inMemoryCache[identity.name] = newModel
            trimPresentationCache()
            return newModel
        } catch (e: SerializationException) {
            Logger.error("Could not map identity", e)
            return null
        }
    }

    private fun trimPresentationCache() {
        while (inMemoryCache.size > MAX_PRESENTATION_CACHE_ENTRIES) {
            val oldestKey = inMemoryCache.entries.firstOrNull()?.key ?: break
            inMemoryCache.remove(oldestKey)
        }
    }

    fun getPresentableCredentialUiModelFromDcql(
        queryId: String,
        credentialQuery: CredentialQuery,
        verifiableCredential: VerifiableCredential,
        credential: Credential,
        identity: IdentityUiModel,
        ocaBundleUrl: String? = null,
        zkpOptions: org.kapunsdk.wallet.process.presentation.ZkpOptions?,
    ): CredentialSelectionUiModel {
        val metadata = CredentialMetadata.fromString(verifiableCredential.metadata)
        val credentialType = metadata?.credentialType ?: CredentialType.Unknown
        val keyAssurance = metadata?.keyMaterial?.toKeyAssurance()

        // Try to get the OCA Bundle for this credential
        val ocaJson = ocaBundleUrl?.let { ocaRepository.getForUrl(it) }?.content
        val ocaBundle = ocaJson?.let { runCatching { json.decodeFromString<OcaBundleJson>(ocaJson) }.getOrNull() }

        val processor =
            ocaBundle?.let { bundle ->
                val jsonPayload = getCredentialJsonPayload(verifiableCredential)
                val languageKey = stringResourceProvider.getString("language_key")
                jsonPayload?.let { OcaProcessor(languageKey, it, bundle) }
            }

        val valueMaps = getRequestedAttributes(credentialQuery, credential)
        val vm = valueMaps.asObject()!!.mapValues { Json.encodeToString(it) }
        val hiddenAttributesList =
            zkpOptions?.equalityProofClaims?.map { claim ->
                getDisclosurePath(claim.path.joinToString("/") { it.toReadableString() })
            } ?: emptyList()
        val attributes = mapPresentableValues(vm, hiddenAttributesList, processor)

        return CredentialSelectionUiModel(
            verifiableCredential.id,
            identity,
            attributes,
            credentialType,
            keyAssurance ?: KeyAssurance.SoftwareLow,
            verifiableCredential,
            responseId = queryId,
            requiresCryptographicHolderBinding = credentialQuery.requireCryptographicHolderBinding != false,
        )
    }

    fun getPresentableCredentialUiModel(
        presentableCredential: PresentableCredential,
        identity: IdentityUiModel,
        ocaBundleUrl: String? = null,
    ): CredentialSelectionUiModel {
        val metadata = CredentialMetadata.fromString(presentableCredential.credential.metadata)
        val credentialType = metadata?.credentialType ?: CredentialType.Unknown
        val keyAssurance = metadata?.keyMaterial?.toKeyAssurance()

        // Try to get the OCA Bundle for this credential
        val ocaJson = ocaBundleUrl?.let { ocaRepository.getForUrl(it) }?.content
        val ocaBundle = ocaJson?.let { runCatching { json.decodeFromString<OcaBundleJson>(ocaJson) }.getOrNull() }

        val processor =
            ocaBundle?.let { bundle ->
                val jsonPayload = getCredentialJsonPayload(presentableCredential.credential)
                val languageKey = stringResourceProvider.getString("language_key")
                jsonPayload?.let { OcaProcessor(languageKey, it, bundle) }
            }

        val attributes = mapPresentableValues(presentableCredential.values, emptyList(), processor)

        return CredentialSelectionUiModel(
            presentableCredential.credential.id,
            identity,
            attributes,
            credentialType,
            keyAssurance ?: KeyAssurance.SoftwareLow,
            presentableCredential.credential,
            presentableCredential,
            presentableCredential.responseId,
            requiresCryptographicHolderBinding = true,
        )
    }

    fun getStringResourceProvider(): StringResourceProvider = stringResourceProvider

    private fun getCredentialJsonPayload(credential: VerifiableCredential): String? {
        val metadata = CredentialMetadata.fromString(credential.metadata) ?: return null
        return WalletCredentialFormatRegistry
            .inspect(metadata.credentialType.name, credential.payload)
            ?.claimsJson
    }

    private fun mapPresentableValues(
        map: Map<String, String>,
        hiddenAttributes: List<String>,
        processor: OcaProcessor?,
    ): List<ProcessedAttribute> {
        val mDocTranslation =
            mapOf(
                "/given_name" to "label_firstname",
                "/age_in_years" to "label_age_in_years",
                "/age_over_12" to "label_age_over_12",
                "/nationality" to "label_nationality",
                "/age_over_18" to "label_age_over_18",
                "/age_over_14" to "label_age_over_14",
                "/age_over_16" to "label_age_over_16",
                "/age_over_21" to "label_age_over_21",
                "/family_name" to "label_lastname",
                "/family_name_birth" to "label_birth_lastname",
                "/birth_date" to "label_birthdate",
                "/age_over_65" to "label_age_over_65",
                "/issuing_authority" to "label_issuing_authority",
                "/birth_place" to "label_birthplace",
                "/issuing_country" to "label_issuing_country",
                "/age_birth_year" to "label_birth_year",
                "/resident_city" to "label_resident_city",
                "/resident_postal_code" to "label_resident_postal_code",
                "/resident_street" to "label_resident_street",
            )

        val sdJwtTranslations =
            mapOf(
                "/given_name" to "label_firstname",
                "/age_in_years" to "label_age_in_years",
                "/age_equal_or_over/12" to "label_age_over_12",
                "/nationalities" to "label_nationality",
                "/age_equal_or_over/18" to "label_age_over_18",
                "/age_equal_or_over/14" to "label_age_over_14",
                "/age_equal_or_over/16" to "label_age_over_16",
                "/age_equal_or_over/21" to "label_age_over_21",
                "/family_name" to "label_lastname",
                "/birth_family_name" to "label_birth_lastname",
                "/birthdate" to "label_birthdate",
                "/age_equal_or_over/65" to "label_age_over_65",
                "/issuing_authority" to "label_issuing_authority",
                "/place_of_birth/locality" to "label_birthplace",
                "/issuing_country" to "label_issuing_country",
                "/age_birth_year" to "label_birth_year",
                "/address/locality" to "label_resident_city",
                "/address/postal_code" to "label_resident_postal_code",
                "/address/street_address" to "label_resident_street",
            )

        val maps = listOf(mDocTranslation, sdJwtTranslations)

        val localizedKeyValues =
            map.map { entry ->
                val disclosurePath = getDisclosurePath(entry.key)

                // Try to use the OCA processor to process the attribute or fallback to the old manual mapping
                val attribute =
                    processor?.processAttribute(disclosurePath)
                        ?: processor?.processAttribute(disclosurePath.trim('/'))
                        ?: run {
                            val name = disclosurePath.trim('/')
                            val value = runCatching { unwrapPresentableValue(entry.value) }.getOrNull() ?: entry.value
                            val label = maps.firstNotNullOfOrNull { it[disclosurePath] } ?: name
                            ProcessedAttribute(
                                attributeName = name,
                                attributeType = AttributeType.Text,
                                attributeValue = AttributeValue.Text(value),
                                label = label,
                            )
                        }
                attribute.copy(isHidden = hiddenAttributes.contains(disclosurePath))
            }

        return sortProcessedAttributes(localizedKeyValues)
    }

    private fun unwrapPresentableValue(jsonString: String): String =
        when (val jsonElement = Json.parseToJsonElement(jsonString)) {
            is JsonPrimitive -> {
                // Check if the JsonPrimitive is a double and remove .0 if it has no fractional part
                jsonElement.doubleOrNull?.let {
                    if (it.toLong().toDouble() == it) {
                        it.toLong().toString()
                    } else {
                        jsonElement.content
                    }
                } ?: jsonElement.content
            }

            is JsonArray -> {
                if (jsonElement.isNotEmpty()) {
                    unwrapPresentableValue(jsonElement.first().toString())
                } else {
                    ""
                }
            }

            is JsonObject -> {
                jsonElement["countryName"]?.let {
                    unwrapPresentableValue(it.toString())
                } ?: jsonElement["value"]?.let {
                    unwrapPresentableValue(it.toString())
                } ?: jsonElement.values.firstOrNull()?.let {
                    unwrapPresentableValue(it.toString())
                } ?: ""
            }
        }

    private fun sortProcessedAttributes(values: List<ProcessedAttribute>): List<ProcessedAttribute> {
        val importanceOrder =
            listOf(
                "label_firstname",
                "label_lastname",
                "label_birth_lastname",
                "label_birthdate",
                "label_nationality",
                "label_issuing_country",
                "label_issuing_authority",
                "label_birthplace",
                "label_resident_city",
                "label_resident_street",
                "label_resident_postal_code",
                "label_birth_year",
                "label_age_in_years",
                "label_age_over_12",
                "label_age_over_14",
                "label_age_over_16",
                "label_age_over_18",
                "label_age_over_21",
                "label_age_over_65",
            )

        val importanceMap = importanceOrder.withIndex().associate { it.value to it.index }

        return values.sortedWith(compareBy { importanceMap[it.attributeName] ?: Int.MAX_VALUE })
    }

    private fun getDeferredCard(identityName: String): LayoutData.Card {
        val ocaBundleModel = ocaRepository.getForUrl(identityName)
        val ocaJson = ocaBundleModel?.content

        if (ocaJson == null) {
            return deferredCard(identityName)
        }

        val ocaProcessor =
            OcaProcessor(
                userLanguage = stringResourceProvider.getString("language_key"),
                payload = ocaJson.toString(),
                ocaBundle = json.decodeFromString<OcaBundleJson>(ocaJson.toString()),
            )
        return ocaProcessor.process(LayoutType.CARD) as LayoutData.Card
    }
}

private fun String.truncate(maxLimit: Int): String =
    if (this.length > maxLimit) {
        this.take(maxLimit - 3) + "..."
    } else {
        this
    }
