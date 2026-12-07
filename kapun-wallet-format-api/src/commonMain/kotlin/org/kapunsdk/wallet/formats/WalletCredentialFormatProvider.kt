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

    /** Other wallet format providers required by this implementation. */
    val dependencies: List<WalletCredentialFormatProvider>
        get() = emptyList()

    /** Install this module's parser and other runtime extensions. */
    fun register()
}

/**
 * Validates and retains the format providers selected for this process.
 *
 * Dependencies register before the selected provider that requires them; otherwise the selected
 * provider order is preserved. This matters for parser implementations that can recognize
 * overlapping serialized inputs. Like the current DCQL registry, format registration is
 * process-scoped and cannot be unloaded or replaced after initialization.
 */
class WalletCredentialFormatRegistry(
    providers: List<WalletCredentialFormatProvider>,
) {
    /** Selected providers and their transitive dependencies, in registration order. */
    val providers: List<WalletCredentialFormatProvider> = resolveProviders(providers)
    val formatIds: List<String> = this.providers.map { it.formatId }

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
    }

    private companion object {
        val registeredProviders = mutableMapOf<String, WalletCredentialFormatProvider>()
        var registeredFormatIds: List<String>? = null

        fun resolveProviders(roots: List<WalletCredentialFormatProvider>): List<WalletCredentialFormatProvider> {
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
