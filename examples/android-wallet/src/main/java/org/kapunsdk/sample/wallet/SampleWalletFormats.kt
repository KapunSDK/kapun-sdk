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

package org.kapunsdk.sample.wallet

import org.kapunsdk.wallet.formats.WalletCredentialFormatProvider
import org.kapunsdk.wallet.formats.WalletCredentialFormatSet
import org.kapunsdk.wallet.formats.bbs.BbsWalletFormat
import org.kapunsdk.wallet.formats.mdoc.MdocWalletFormat
import org.kapunsdk.wallet.formats.openbadges.OpenBadgesWalletFormat
import org.kapunsdk.wallet.formats.sdjwt.SdJwtWalletFormat
import org.kapunsdk.wallet.formats.w3c.W3cWalletFormat

/** Fixed format composition matching this application's Gradle dependencies. */
internal object SampleWalletFormats : WalletCredentialFormatSet {
    override val providers: List<WalletCredentialFormatProvider> =
        listOf(
            // Comment out individual entries here to check that the sample handles an omitted provider.
            MdocWalletFormat,
            BbsWalletFormat,
            OpenBadgesWalletFormat,
            W3cWalletFormat,
            SdJwtWalletFormat,
        )
}
