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

package org.kapunsdk.wallet.credentials.metadata

import org.kapunsdk.credentials.models.metadata.KeyMaterial
import org.kapunsdk.wallet.extensions.toFrostBackup
import uniffi.kapun_wallet_rust.SoftwareKeyPair

inline fun KeyMaterial.getPublicKey(frostBlob: String? = null): ByteArray? =
    when (this) {
        is KeyMaterial.Local.HardwareBacked -> {
            publicKey
        }

        is KeyMaterial.Frost -> {
            frostBlob?.toFrostBackup()?.pubKeyPackage
        }

        is KeyMaterial.Local.SoftwareBacked -> {
            SoftwareKeyPair
                .fromPrivateKey(privateKey)
                .asNativeSigner()
                .publicKey()
        }

        is KeyMaterial.Cloud -> {
            hsmReference.batchPublicKey ?: hsmReference.publicKey
        }

        is KeyMaterial.Unusable, is KeyMaterial.Local.ClaimBased -> {
            null
        }
    }
