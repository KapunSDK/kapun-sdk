/* Copyright 2026 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
 * without warranties or conditions of any kind, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.kapunsdk.wallet.formats

/** Format-neutral fields the wallet may use for display and storage decisions. */
data class WalletCredentialFormatInspection(
    val documentType: String? = null,
    val claimsJson: String? = null,
    val issuedAtEpochSeconds: Long? = null,
    val expiresAtEpochSeconds: Long? = null,
    val ocaUrl: String? = null,
    val signatureValid: Boolean? = null,
    val previewImage: WalletCredentialFormatImage? = null,
)

/** Optional credential artwork returned as format-neutral image bytes. */
data class WalletCredentialFormatImage(
    val bytes: ByteArray,
    val mediaType: String,
)

/**
 * A wallet format module installs the format-specific adapters it owns.
 *
 * Implementations are supplied by the host application to `KapunSdk.initialize`; the wallet core
 * does not discover or instantiate concrete formats. Registration should be idempotent because
 * DCQL and UniFFI component registries can have process lifetime.
 */
interface WalletCredentialFormatProvider {
    /** Stable identifier for this format implementation. */
    val formatId: String

    /** Legacy storage type names accepted by this provider. */
    val metadataFormatIds: List<String>
        get() = listOf(formatId)

    /** OID4VCI protocol format identifiers this provider can handle. */
    val protocolFormatIds: List<String>
        get() = emptyList()

    /** Tie-breaker for providers that support the same protocol format identifier. */
    val protocolFormatPriority: Int
        get() = 0

    /** Maximum number of credentials the issuer may return in a single batch. */
    val maxIssuanceBatchSize: UInt?
        get() = null

    /** Other modules required by this implementation; those modules must be build dependencies. */
    val dependencies: List<WalletCredentialFormatProvider>
        get() = emptyList()

    /** Initialize this module's native parser adapter for the fixed build. */
    fun register()

    /** Inspect a stored or newly issued payload using this format's parser. */
    fun inspect(payload: String): WalletCredentialFormatInspection? = null

    /** Resolve an issuer response to this provider's metadata format ID. */
    fun resolveMetadataFormatId(
        protocolFormatId: String?,
        payload: String,
    ): String? =
        if (protocolFormatId == null || protocolFormatId in protocolFormatIds) {
            metadataFormatIds.firstOrNull().takeIf { inspect(payload) != null }
        } else {
            null
        }
}

/**
 * Fixed format composition supplied by the build that assembles a wallet.
 *
 * Implementations should be source-level constants in a wallet distribution or application
 * module. This is deliberately a single composition object rather than a runtime plugin list;
 * the selected modules and their native libraries are determined by build dependencies.
 */
interface WalletCredentialFormatSet {
    val providers: List<WalletCredentialFormatProvider>
}

/** Wallet build with no credential format modules linked. */
object NoWalletCredentialFormats : WalletCredentialFormatSet {
    override val providers: List<WalletCredentialFormatProvider> = emptyList()
}

/**
 * Validates the fixed provider set selected by build dependencies.
 *
 * The set is authored in a build composition object. Its order is retained and matters when
 * parsers can recognize overlapping serialized inputs. Provider dependencies are expanded from
 * the fixed set and must also be present in the Gradle dependency graph.
 */
class WalletCredentialFormatRegistry(
    formatSet: WalletCredentialFormatSet,
) {
    /** Providers selected by the build, with dependencies, in initialization order. */
    val providers: List<WalletCredentialFormatProvider> = resolveProviders(formatSet.providers)
    val formatIds: List<String> = this.providers.map { it.formatId }
    private val providersByMetadataFormatId: Map<String, WalletCredentialFormatProvider> =
        this.providers
            .flatMap { provider -> provider.metadataFormatIds.map { it to provider } }
            .also { entries ->
                require(entries.all { it.first.isNotBlank() }) { "Credential metadata format IDs must not be blank" }
                require(entries.map { it.first }.distinct().size == entries.size) {
                    "Credential metadata format IDs must map to exactly one provider"
                }
            }
            .toMap()

    init {
        require(formatIds.all { it.isNotBlank() }) { "Credential format IDs must not be blank" }
        require(formatIds.distinct().size == formatIds.size) {
            "Credential format providers must have unique format IDs"
        }
    }

    /** Register all selected providers once for this process. */
    fun register() {
        val existingFormatIds = registeredFormatIds
        if (existingFormatIds != null) {
            require(existingFormatIds == formatIds) {
                "Credential formats are process-scoped and must be selected on the first wallet initialization"
            }
            providers.forEach { provider ->
                check(registeredProviders[provider.formatId] === provider) {
                    "A different provider is already registered for ${provider.formatId}"
                }
            }
            activeRegistry = this
            return
        }

        providers.forEach { provider ->
            val existingProvider = registeredProviders[provider.formatId]
            check(existingProvider == null || existingProvider === provider) {
                "A different provider is already registered for ${provider.formatId}"
            }
            provider.register()
            registeredProviders[provider.formatId] = provider
        }
        registeredFormatIds = formatIds
        activeRegistry = this
    }

    /** Ask the selected provider to inspect a payload stored under the given format ID. */
    fun inspect(
        metadataFormatId: String,
        payload: String,
    ): WalletCredentialFormatInspection? =
        providersByMetadataFormatId[metadataFormatId]?.inspect(payload)

    /** Ask the selected providers to recognize a payload without a format hint. */
    fun inspectAny(payload: String): WalletCredentialFormatInspection? =
        providers
            .asSequence()
            .sortedByDescending { it.protocolFormatPriority }
            .mapNotNull { it.inspect(payload) }
            .firstOrNull()

    fun supportsProtocolFormat(protocolFormatId: String): Boolean =
        providers.any { protocolFormatId in it.protocolFormatIds }

    fun resolveMetadataFormatId(
        protocolFormatId: String?,
        payload: String,
    ): String? =
        providers
            .asSequence()
            .filter { protocolFormatId == null || protocolFormatId in it.protocolFormatIds }
            .sortedByDescending { it.protocolFormatPriority }
            .mapNotNull { it.resolveMetadataFormatId(protocolFormatId, payload) }
            .firstOrNull()

    fun maxIssuanceBatchSize(
        protocolFormatId: String,
        requestedBatchSize: UInt,
    ): UInt =
        providers
            .asSequence()
            .filter { protocolFormatId in it.protocolFormatIds }
            .mapNotNull { it.maxIssuanceBatchSize }
            .minOrNull()
            ?.coerceAtMost(requestedBatchSize)
            ?: requestedBatchSize

    companion object {
        private val registeredProviders = mutableMapOf<String, WalletCredentialFormatProvider>()
        private var registeredFormatIds: List<String>? = null
        private var activeRegistry: WalletCredentialFormatRegistry? = null

        /** The process-selected registry, set by [register]. */
        fun inspect(
            metadataFormatId: String,
            payload: String,
        ): WalletCredentialFormatInspection? =
            activeRegistry?.inspect(metadataFormatId, payload)

        /** Ask the process-selected providers to recognize a payload without a format hint. */
        fun inspectAny(payload: String): WalletCredentialFormatInspection? =
            activeRegistry?.inspectAny(payload)

        private fun resolveProviders(roots: List<WalletCredentialFormatProvider>): List<WalletCredentialFormatProvider> {
            val resolved = mutableListOf<WalletCredentialFormatProvider>()
            val providersById = mutableMapOf<String, WalletCredentialFormatProvider>()
            val visiting = mutableSetOf<String>()
            val visited = mutableSetOf<String>()

            fun visit(provider: WalletCredentialFormatProvider) {
                require(provider.formatId.isNotBlank()) { "Credential format IDs must not be blank" }

                val existing = providersById[provider.formatId]
                check(existing == null || existing === provider) {
                    "Multiple providers were supplied for ${provider.formatId}"
                }
                providersById[provider.formatId] = provider

                if (provider.formatId in visited) return
                check(visiting.add(provider.formatId)) {
                    "Credential format dependency cycle detected at ${provider.formatId}"
                }

                provider.dependencies.forEach(::visit)

                visiting.remove(provider.formatId)
                visited.add(provider.formatId)
                resolved += provider
            }

            roots.forEach(::visit)
            return resolved
        }

    }
}
