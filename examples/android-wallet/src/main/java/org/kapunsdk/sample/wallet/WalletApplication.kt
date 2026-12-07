/* Copyright 2024 Ubique Innovation AG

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
package org.kapunsdk.sample.wallet

import android.app.Application
import org.kapunsdk.proximity.KapunProximity
import org.kapunsdk.sample.wallet.di.viewModelsModule
import org.kapunsdk.util.log.platformConsoleLogSink
import org.kapunsdk.wallet.KapunSdk
import org.kapunsdk.wallet.formats.bbs.BbsWalletFormat
import org.kapunsdk.wallet.formats.mdoc.MdocWalletFormat
import org.kapunsdk.wallet.formats.openbadges.OpenBadgesWalletFormat
import org.koin.android.ext.koin.androidContext
import org.koin.core.context.startKoin

class WalletApplication : Application() {
    override fun onCreate() {
        super.onCreate()

        // platformConsoleLogSink() restores the SDK's old unconditional console-logging
        // behavior (Logcat here); a real host app would instead implement LogSink to forward
        // into its own logging pipeline. Without any sink, the SDK logs nothing.
        KapunSdk(this).initialize(
            logSink = platformConsoleLogSink(),
            credentialFormats =
                listOf(
                    BbsWalletFormat,
                    MdocWalletFormat,
                    OpenBadgesWalletFormat,
                ),
        )
        KapunProximity(this).initialize()

        startKoin {
            androidContext(this@WalletApplication)
            modules(
                viewModelsModule(),
            )
        }
    }
}
