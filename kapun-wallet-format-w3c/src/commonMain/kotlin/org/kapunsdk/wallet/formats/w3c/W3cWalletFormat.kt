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

package org.kapunsdk.wallet.formats.w3c

import org.kapunsdk.W3CParser
import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.sdjwt.SdJwtWalletFormat

/** Installs W3C SD-JWT's DCQL parser into the shared DCQL runtime. */
object W3cWalletFormat : WalletCredentialFormatProvider {
    override val formatId: String = "w3c-sd-jwt"
    override val dependencies: List<WalletCredentialFormatProvider> = listOf(SdJwtWalletFormat)

    override fun register() = W3CParser.register()
}
