/* Copyright 2026 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
 */

package org.kapunsdk.sample.wallet.feature.proximity

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import org.kapunsdk.DcqlQuerySerializer
import org.kapunsdk.credentials.Mdoc
import org.kapunsdk.credentials.SdJwt
import org.kapunsdk.credentials.W3C
import org.kapunsdk.credentials.toClaimsPointer
import org.kapunsdk.serializeCredential
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.util.extensions.get
import org.kapunsdk.util.extensions.toCbor
import org.kapunsdk.wallet.formats.WalletCredentialFormatRegistry
import org.kapunsdk.wallet.formats.WalletCredentialPresentationContext
import org.kapunsdk.wallet.formats.WalletCredentialPresentationInput
import org.koin.core.component.KoinComponent
import org.koin.core.module.dsl.viewModelOf
import org.koin.dsl.module
import uniffi.kapun_credential_core_rust.SignatureCreator
import uniffi.kapun_crypto_rust.CertificateData
import uniffi.kapun_crypto_rust.SoftwareKeyPair
import uniffi.kapun_crypto_rust.SubjectIdentifier
import uniffi.kapun_crypto_rust.createCert
import uniffi.kapun_dcql_rust.parseCredential
import uniffi.kapun_dcql_rust.selectParsedCredentials
import uniffi.kapun_util_rust.Value

enum class SampleFormatDemo(
    val title: String,
    val providerFormatId: String,
    val dcqlFormat: String,
    val requiresExternalCredential: Boolean = false,
) {
    SD_JWT("SD-JWT", "sd-jwt", "dc+sd-jwt"),
    W3C_SD_JWT("W3C SD-JWT", "w3c-sd-jwt", "vc+sd-jwt"),
    MDOC("mDoc", "mso_mdoc", "mso_mdoc"),
    BBS("BBS", "bbs-termwise", "bbs-termwise", requiresExternalCredential = true),
    OPEN_BADGES("Open Badges", "openbadges-3", "ldp_vc", requiresExternalCredential = true),
}

internal class FormatPresentationDemoViewModel :
    ViewModel(),
    KoinComponent {
    companion object {
        val koinModule = module { viewModelOf(::FormatPresentationDemoViewModel) }
    }

    private val statusMutable =
        MutableStateFlow(
            "Choose a format. SD-JWT, W3C SD-JWT, and mDoc are issued locally; BBS and Open Badges use pasted issuer-signed credentials.",
        )
    val status = statusMutable.asStateFlow()

    fun run(
        format: SampleFormatDemo,
        suppliedCredential: String? = null,
        bbsIssuerPublicKey: String = "",
        bbsIssuerId: String = "",
        bbsIssuerKeyId: String = "",
    ) {
        viewModelScope.launch {
            statusMutable.value = "Running ${format.title} DCQL selection and presentation…"
            statusMutable.value =
                runCatching {
                    createPresentation(
                        format,
                        suppliedCredential,
                        bbsIssuerPublicKey,
                        bbsIssuerId,
                        bbsIssuerKeyId,
                    )
                }.fold(
                    onSuccess = { "${format.title}: DCQL selected the credential and created a presentation.\n\n$it" },
                    onFailure = { "${format.title}: ${it.message ?: it::class.simpleName ?: "Presentation failed"}" },
                )
        }
    }

    private suspend fun createPresentation(
        format: SampleFormatDemo,
        suppliedCredential: String?,
        bbsIssuerPublicKey: String,
        bbsIssuerId: String,
        bbsIssuerKeyId: String,
    ): String {
        val registry = WalletCredentialFormatRegistry.active()
        val provider =
            registry.providers.firstOrNull { it.formatId == format.providerFormatId }
                ?: error("${format.title} provider is not registered. Enable it in SampleWalletFormats.")
        val queryId = "sample-${format.name.lowercase()}"
        val query = DcqlQuerySerializer.fromJson(dcqlQuery(queryId, format))
        val queryCredential = query.credentials?.singleOrNull() ?: error("Invalid sample DCQL query")

        val issued =
            when (format) {
                SampleFormatDemo.SD_JWT -> {
                    issueSdJwt()
                }

                SampleFormatDemo.W3C_SD_JWT -> {
                    issueW3cSdJwt()
                }

                SampleFormatDemo.MDOC -> {
                    issueMdoc()
                }

                SampleFormatDemo.BBS, SampleFormatDemo.OPEN_BADGES -> {
                    val payload = suppliedCredential?.trim().orEmpty()
                    require(payload.isNotEmpty()) { "Paste an issuer-signed ${format.title} credential first." }
                    SampleCredential(payload, signer = null)
                }
            }

        val queryPayload =
            if (format == SampleFormatDemo.OPEN_BADGES) {
                // DCQL sees the issuer's JSON-LD credential; the presentation adapter accepts the
                // credential package's canonical serialized wrapper.
                W3C.OpenBadge303.parse(issued.payload.encodeToByteArray()).originalString
            } else {
                issued.payload
            }
        // Parse once into an opaque credential handle. DCQL selection passes that handle to Rust
        // instead of sending the serialized payload through the selector FFI method.
        val parsedCredential =
            parseCredential(queryPayload)
                ?: error("No registered format parser accepted the ${format.title} credential.")
        val selected =
            selectParsedCredentials(query, listOf(parsedCredential))
                .asSequence()
                .flatMap { it.setOptions.asSequence().flatten() }
                .firstOrNull { it.id == queryId }
                ?: error("The sample credential did not satisfy its DCQL query.")
        val selectedPayload =
            selected.options
                .firstOrNull()
                ?.credential
                ?.serializeCredential()
                ?: error("DCQL returned no selected credential.")
        val presentationPayload =
            if (format == SampleFormatDemo.OPEN_BADGES) {
                W3C.OpenBadge303.parse(selectedPayload.encodeToByteArray()).serialized()
            } else {
                selectedPayload
            }

        val context =
            WalletCredentialPresentationContext(
                audience = "https://verifier.example",
                nonce = "sample-dcql-nonce",
                responseUri = "https://wallet.example/response",
                responseMode = null,
                transactionDataSpecVersion = null,
                jwkThumbprint = null,
                zkpIssuerPublicKey = bbsIssuerPublicKey.trim().ifEmpty { null },
                zkpIssuerId = bbsIssuerId.trim().ifEmpty { null },
                zkpIssuerKeyId = bbsIssuerKeyId.trim().ifEmpty { null },
                deviceBindingType = "sigma",
            )
        val output =
            registry
                .createPresentations(
                    listOf(
                        WalletCredentialPresentationInput(
                            queryId = queryId,
                            metadataFormatId = provider.metadataFormatIds.firstOrNull() ?: provider.formatId,
                            payload = presentationPayload,
                            query = queryCredential,
                            transactionData = null,
                            signer = issued.signer,
                            signerPublicKey = null,
                        ),
                    ),
                    context,
                ).single()
        return "query=${output.queryId}, token length=${output.token.length}\n${output.token.take(
            420,
        )}${if (output.token.length > 420) "…" else ""}"
    }

    private fun issueSdJwt(): SampleCredential {
        val issuerKey = SoftwareKeyPair()
        val holderKey = SoftwareKeyPair()
        val claims: Value =
            Json.decodeFromString(
                """{"iss":"https://issuer.example","vct":"wallet-sample","given_name":"Sample","family_name":"Holder"}""",
            )
        val credential =
            SdJwt.create(
                claims,
                listOf(listOf("given_name").toClaimsPointer()!!),
                "sample-issuer-key",
                SampleSigner(issuerKey),
                null,
            ) ?: error("Could not issue the sample SD-JWT credential")
        return SampleCredential(credential.innerJwt.originalSdjwt, SampleSigner(holderKey))
    }

    private fun issueW3cSdJwt(): SampleCredential {
        val issuerKey = SoftwareKeyPair()
        val holderKey = SoftwareKeyPair()
        val claims: Value =
            Json.decodeFromString(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","SampleCredential"],"issuer":"https://issuer.example","credentialSubject":{"given_name":"Sample","family_name":"Holder"}}""",
            )
        val credential =
            W3C.SdJwt.create(
                claims,
                listOf(listOf("credentialSubject", "given_name").toClaimsPointer()!!),
                "sample-issuer-key",
                SampleSigner(issuerKey),
                null,
            ) ?: error("Could not issue the sample W3C SD-JWT credential")
        return SampleCredential(credential.inner.originalSdjwt, SampleSigner(holderKey))
    }

    private fun issueMdoc(): SampleCredential {
        val issuerKey = SoftwareKeyPair()
        val deviceKey = SoftwareKeyPair()
        val issuerJwk: Value = Json.decodeFromString(issuerKey.jwkString())
        val certificate =
            createCert(
                CertificateData(
                    issuer = SubjectIdentifier(commonName = "Kapun sample issuer", country = "CH"),
                    subject = SubjectIdentifier(commonName = "Kapun sample issuer", country = "CH"),
                    notBefore = 1_700_000_000,
                    notAfter = 2_000_000_000,
                ),
                issuerKey.publicKeySpkiDer(),
                issuerKey.privateKeyPkcs8Der(),
            ) ?: error("Could not create the sample mDoc issuer certificate")
        val properties =
            mapOf(
                "org.iso.18013.5.1" to
                    mapOf(
                        "given_name" to "Sample",
                        "family_name" to "Holder",
                    ),
            ).toCbor()
        val credential =
            Mdoc
                .create(
                    properties,
                    SampleSigner(issuerKey),
                    "org.iso.18013.5.1.mDL",
                    listOf(certificate),
                    Json.decodeFromString(deviceKey.jwkString()),
                ).getOrThrow()
        return SampleCredential(credential.mdoc.originalMdoc, SampleSigner(deviceKey))
    }

    private fun dcqlQuery(
        queryId: String,
        format: SampleFormatDemo,
    ): String =
        when (format) {
            SampleFormatDemo.SD_JWT -> {
                """{"credentials":[{"id":"$queryId","format":"${format.dcqlFormat}","meta":{"vct_values":["wallet-sample"]},"claims":[{"path":["given_name"]}]}]}"""
            }

            SampleFormatDemo.W3C_SD_JWT -> {
                """{"credentials":[{"id":"$queryId","format":"${format.dcqlFormat}","claims":[{"path":["credentialSubject","given_name"]}]}]}"""
            }

            SampleFormatDemo.MDOC -> {
                """{"credentials":[{"id":"$queryId","format":"${format.dcqlFormat}","meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"claims":[{"path":["org.iso.18013.5.1","given_name"]}]}]}"""
            }

            SampleFormatDemo.BBS -> {
                """{"credentials":[{"id":"$queryId","format":"${format.dcqlFormat}"}]}"""
            }

            SampleFormatDemo.OPEN_BADGES -> {
                """{"credentials":[{"id":"$queryId","format":"${format.dcqlFormat}","meta":{"type_values":[["VerifiableCredential","OpenBadgeCredential"]]}}]}"""
            }
        }
}

private data class SampleCredential(
    val payload: String,
    val signer: SignatureCreator?,
)

private class SampleSigner(
    private val keyPair: SoftwareKeyPair,
) : SignatureCreator {
    override fun alg(): String = "ES256"

    override fun sign(bytes: ByteArray): ByteArray = keyPair.signWithKey(bytes)
}
