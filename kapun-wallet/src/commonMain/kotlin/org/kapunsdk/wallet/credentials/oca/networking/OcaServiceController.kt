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

package org.kapunsdk.wallet.credentials.oca.networking

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.Url
import io.ktor.util.encodeBase64
import kotlinx.serialization.json.Json
import org.kapunsdk.credentials.models.credential.CredentialMetadata
import org.kapunsdk.issuance.metadata.data.CredentialConfiguration
import org.kapunsdk.issuance.metadata.data.CredentialIssuerMetadataClaims
import org.kapunsdk.util.extensions.asObject
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.wallet.credentials.mapping.defaults.OcaBundleFactory
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.resources.StringResourceProvider
import org.koin.core.module.dsl.singleOf
import org.koin.dsl.module
import uniffi.kapun_credential_core_rust.Credential

class OcaServiceController(
    val client: HttpClient,
    val stringResourceProvider: StringResourceProvider,
    val json: Json,
) {
    companion object {
        val koinModule =
            module {
                singleOf(::OcaServiceController)
            }
    }

    suspend fun getOcaBundleForUrl(url: String): String =
        client
            .get(url) {
                header(HttpHeaders.CacheControl, null)
            }.bodyAsText()

    suspend fun getDataFromUrl(url: String): String = client.get(Url(url.trim('"'))).bodyAsText()

    suspend fun getOcaFromMetadata(
        locale: String,
        metadata: CredentialIssuerMetadataClaims?,
        credential: Credential,
        credentialMetadata: CredentialMetadata,
    ): String? {
        val inspection =
            WalletCredentialFormatRegistry.inspect(credential.credential.formatId, credential.credential.payload)
                ?: return null
        val jsonContent = inspection.claimsJson ?: return null
        val docType = inspection.documentType ?: return null

        val credentialConfiguration =
            metadata?.credentialConfigurationsSupported?.values?.firstOrNull {
                when (it) {
                    is CredentialConfiguration.Mdoc -> it.doctype == docType
                    is CredentialConfiguration.SdJwt -> it.vct == docType
                    is CredentialConfiguration.Bbs -> it.format == "zkp_vc"
                    else -> false
                }
            }
        val display = credentialConfiguration?.getDisplayMetadata()?.firstOrNull()
        val backgroundImage =
            try {
                if (display?.backgroundImage?.uri?.startsWith("data:") == true) {
                    display.backgroundImage?.uri
                } else {
                    display?.backgroundImage?.uri?.let {
                        client.get(it).bodyAsBytes().encodeBase64()
                    }
                }
            } catch (_: Exception) {
                null
            }

        val metadataType = (credentialConfiguration as? CredentialConfiguration.Bbs)?.vct ?: docType
        val bundle =
            OcaBundleFactory.createOcaFromDisplayMetadata(
                locale,
                stringResourceProvider,
                backgroundImage,
                metadata,
                metadataType,
                jsonContent,
            )
        return bundle?.let { json.encodeToString(it) }
    }
}
