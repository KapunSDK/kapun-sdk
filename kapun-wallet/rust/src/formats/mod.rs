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

//! Format agnostic structs for credential handling
use crate::ApiError;
use crate::formats::mdoc::{device_signature, helper};
use crate::signing::NativeSigner;
use mdoc::helper as mdoc_helper;
use mdoc::helper::CBorHelper;
use std::sync::Arc;

pub mod mdoc;
pub mod sdjwt;

#[cfg_attr(feature = "uniffi", uniffi::export)]
/// Get the device signature
pub fn get_device_signature(
    signer: Arc<dyn NativeSigner>,
    doc_type: String,
    transcript: &[u8],
) -> Result<Vec<u8>, ApiError> {
    let session_transcript = mdoc_helper::deserialize(transcript)?;
    let device_signature = device_signature(signer, doc_type, session_transcript)?;
    let device_signature_bytes = helper::serialize(&device_signature)?;
    Ok(device_signature_bytes)
}

#[cfg(test)]
mod test_mdoc_namespace {
    use base64::Engine;

    use kapun_util_rust::log::{self, LogPriority};

    use super::mdoc::{self, helper::CBorHelper};

    #[test]
    fn test_mdoc() {
        let m = "omppc3N1ZXJBdXRohEOhASahGCFZAugwggLkMIICaqADAgECAhRyMm32Ywiae1APjD8mpoXLwsLSyjAKBggqhkjOPQQDAjBcMR4wHAYDVQQDDBVQSUQgSXNzdWVyIENBIC0gVVQgMDExLTArBgNVBAoMJEVVREkgV2FsbGV0IFJlZmVyZW5jZSBJbXBsZW1lbnRhdGlvbjELMAkGA1UEBhMCVVQwHhcNMjMwOTAyMTc0MjUxWhcNMjQxMTI1MTc0MjUwWjBUMRYwFAYDVQQDDA1QSUQgRFMgLSAwMDAxMS0wKwYDVQQKDCRFVURJIFdhbGxldCBSZWZlcmVuY2UgSW1wbGVtZW50YXRpb24xCzAJBgNVBAYTAlVUMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESQR81BwtG6ZqjrWQYWWw5pPeGxzlr3ptXIr3ftI93rJ_KvC9TAgqJTakJAj2nV4yQGLJl0tw-PhwfbHDrIYsWKOCARAwggEMMB8GA1UdIwQYMBaAFLNsuJEXHNekGmYxh0Lhi8BAzJUbMBYGA1UdJQEB_wQMMAoGCCuBAgIAAAECMEMGA1UdHwQ8MDowOKA2oDSGMmh0dHBzOi8vcHJlcHJvZC5wa2kuZXVkaXcuZGV2L2NybC9waWRfQ0FfVVRfMDEuY3JsMB0GA1UdDgQWBBSB7_ScXIMKUKZGvvdQeFpTPj_YmzAOBgNVHQ8BAf8EBAMCB4AwXQYDVR0SBFYwVIZSaHR0cHM6Ly9naXRodWIuY29tL2V1LWRpZ2l0YWwtaWRlbnRpdHktd2FsbGV0L2FyY2hpdGVjdHVyZS1hbmQtcmVmZXJlbmNlLWZyYW1ld29yazAKBggqhkjOPQQDAgNoADBlAjBF-tqi7y2VU-u0iETYZBrQKp46jkord9ri9B55Xy8tkJsD8oEJlGtOLZKDrX_BoYUCMQCbnk7tUBCfXw63ACzPmLP-5BFAfmXuMPsBBL7Wc4Lqg94fXMSI5hAXZAEyJ0NATQpZAh3YGFkCGKZnZG9jVHlwZXgbZXUuZXVyb3BhLmVjLmV1ZGkubG95YWx0eS4xZ3ZlcnNpb25jMS4wbHZhbGlkaXR5SW5mb6Nmc2lnbmVkwHQyMDI0LTA5LTIwVDEyOjQ3OjM5Wml2YWxpZEZyb23AdDIwMjQtMDktMjBUMTI6NDc6MzlaanZhbGlkVW50aWzAdDIwMjQtMTItMTlUMDA6MDA6MDBabHZhbHVlRGlnZXN0c6F4G2V1LmV1cm9wYS5lYy5ldWRpLmxveWFsdHkuMaYAWCDHHhXrAuGS8sASwaj8VYFovhA52ebPqvHmiGketazyFgFYINJuOkjZweO-J4bpTEcI9mh6LhwbDpKrP5zvguea7qVDAlggcHq1-b9rczZR1x8OojBe5rBVUznSxqi82RH59IMWAhwDWCAp22CArLhUzNnJwFB746Q7qDDQfSlZOOUUb-zxnrvyoQRYIOxQxGvuLn3radJ7c54sPNuSo3rt-IPQnjhK-xSarVi_BVggsXWRZrVOJjQ69bEIGvYFxgFcmrmVa1ZrcVsA9tqfypFtZGV2aWNlS2V5SW5mb6FpZGV2aWNlS2V5pAECIAEhWCBOkUvzZbZglSVkpvHgI-DItlLN81xPXsxOx-vSwk6YhCJYIGdbpUyCN43_uwbHSFzXVx9MTX2zOjSDYGCTQvmbFiIDb2RpZ2VzdEFsZ29yaXRobWdTSEEtMjU2WEDUtjd79sFcGUEBuPOocua_LtpD3wRbQ5t2IgzaINkMeaL4y28yLhd6QhVZtMtm_xxtKcjC40BBabFNl0u5MVjUam5hbWVTcGFjZXOheBtldS5ldXJvcGEuZWMuZXVkaS5sb3lhbHR5LjGG2BhYZKRmcmFuZG9tWCD7A-91DZEMxZvJw-V_x6rgTfpKlo72w9PFz36KQw3fgmhkaWdlc3RJRABsZWxlbWVudFZhbHVlZHRlc3RxZWxlbWVudElkZW50aWZpZXJrZmFtaWx5X25hbWXYGFhtpGZyYW5kb21YIMN9QeRtbfswZd5nrNWuOLzu5jsZPhNPmWuuTXfyzwgbaGRpZ2VzdElEAWxlbGVtZW50VmFsdWXZA-xqMjAyNC0xMi0xOXFlbGVtZW50SWRlbnRpZmllcmtleHBpcnlfZGF0ZdgYWG-kZnJhbmRvbVggCTyy3HyQtejRH1PMFi6HKcU7J0aSZbVVr_a8SEAO0JJoZGlnZXN0SUQCbGVsZW1lbnRWYWx1ZdkD7GoyMDI0LTA5LTIwcWVsZW1lbnRJZGVudGlmaWVybWlzc3VhbmNlX2RhdGXYGFhgpGZyYW5kb21YINqyyJ2Qco5SnC2w8E8PvrPkT2eUcEd2xNmkpvX5RkaLaGRpZ2VzdElEA2xlbGVtZW50VmFsdWVkdGVzdHFlbGVtZW50SWRlbnRpZmllcmdjb21wYW552BhYYqRmcmFuZG9tWCAggN8oiqY0zTbfSXD7VKLdvH89TKET1tLFadiDkgMiPmhkaWdlc3RJRARsZWxlbWVudFZhbHVlZHRzZXRxZWxlbWVudElkZW50aWZpZXJpY2xpZW50X2lk2BhYY6RmcmFuZG9tWCCPeLiffdt0c0J4r9cR4zQRbNflliQSHVK33b1_zTS5hGhkaWdlc3RJRAVsZWxlbWVudFZhbHVlZHRlc3RxZWxlbWVudElkZW50aWZpZXJqZ2l2ZW5fbmFtZQ==";
        let decoder = if m.contains("=") {
            base64::prelude::BASE64_URL_SAFE
        } else {
            base64::prelude::BASE64_URL_SAFE_NO_PAD
        };
        let Ok(decoded) = decoder.decode(&m) else {
            log::log(LogPriority::ERROR, "MDOC", "invalid encoding");
            panic!()
        };
        let Ok(deserialized) = mdoc::helper::deserialize(&decoded) else {
            log::log(LogPriority::ERROR, "MDOC", "no cbor?");
            panic!()
        };
        mdoc::namespaces_to_json_map(&deserialized.get("nameSpaces").unwrap(), true).unwrap();
    }
}
