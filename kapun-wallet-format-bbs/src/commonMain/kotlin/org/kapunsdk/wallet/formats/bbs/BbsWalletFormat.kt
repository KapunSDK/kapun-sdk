/* Copyright 2026 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
without warranties or conditions of any kind, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
 */

package org.kapunsdk.wallet.formats.bbs

import kotlinx.serialization.json.Json
import org.kapunsdk.BbsParser
import org.kapunsdk.credentials.Bbs
import org.kapunsdk.util.extensions.asString
import org.kapunsdk.wallet.formats.WalletCredentialFormatInspection
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider

/** Installs BBS's DCQL parser into the shared DCQL runtime. */
object BbsWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "bbs-termwise"
    override val metadataFormatIds: List<String> = listOf("BbsTermwise")
    override val protocolFormatIds: List<String> = listOf("zkp_vc")
    override val maxIssuanceBatchSize: UInt = 1u

    override fun register() = BbsParser.register()

    override fun inspect(payload: String): WalletCredentialFormatInspection? =
        runCatching {
            val body = Bbs.parse(payload).body()
            WalletCredentialFormatInspection(
                documentType = body["@id"].asString(),
                claimsJson = Json.encodeToString(body),
                ocaUrl = body["http://schema.org/ocaUrl"].asString(),
            )
        }.getOrNull()
}
