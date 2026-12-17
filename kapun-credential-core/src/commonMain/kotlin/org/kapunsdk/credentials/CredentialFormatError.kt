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

package org.kapunsdk.credentials

/** Errors shared by credential formats without introducing a dependency on a concrete format. */
sealed interface CredentialFormatError {
    data class InvalidFormat(
        override val message: String,
    ) : Throwable(message),
        CredentialFormatError
}
