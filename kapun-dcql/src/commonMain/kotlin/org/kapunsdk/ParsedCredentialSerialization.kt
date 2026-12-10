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

package org.kapunsdk

import uniffi.kapun_credential_core_rust.PointerPart
import uniffi.kapun_dcql_rust.Credential

/** Return the canonical input string retained by the parser for a DCQL credential. */
fun Credential.serializeCredential(): String =
    when (this) {
        is Credential.MdocCredential -> v1.serialize()
        is Credential.SdJwtCredential -> v1.serialize()
        is Credential.BbsCredential -> v1.serialize()
        is Credential.W3cCredential -> v1.serialize()
        is Credential.OpenBadge303Credential -> v1.serialize()
        is Credential.Other -> v1.serialize()
    }

/** Format-neutral display label for a DCQL claim path segment. */
fun PointerPart.toReadableString(): String =
    when (this) {
        is PointerPart.String -> v1
        is PointerPart.Index -> v1.toString()
        is PointerPart.Null -> "null"
    }
