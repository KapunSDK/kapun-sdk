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

use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine, prelude::BASE64_STANDARD};
use kapun_dcql_bbs_rust::bbs::{
    BbsClaimBasedPresentationRust, BbsRust, ClaimBasedParams, DeviceBindingType,
    bbs_derive_claim_based_proof,
};
use next_gen_signatures::crypto::zkp::{serialize_public_key_uncompressed, serialize_signature};
use num_bigint::BigUint;
use rand_core::{OsRng, RngCore};
use rdf_util::{ObjectId, Value};
use serde_json::json;
use zkp_util::{
    EcdsaSignature, SECP_GEN,
    device_binding::{SecpFr, limbs_from_coordinate},
    keypair::generate_keypair,
    vc::issuance::issue,
};

const ISSUER: &str = "did:example:issuer";
const KEY_ID: &str = "did:example:issuer#key";
const MEDICATION: &str = "https://example.org/medication_name";
const COMMON: [(&str, &str); 3] = [
    ("https://example.org/given_name", "Max"),
    ("https://example.org/family_name", "Mustermann"),
    ("https://example.org/birth_date", "2000-01-01"),
];

#[test]
fn compact_native_combined_presentation() {
    let (pk, sk) = generate_keypair(&mut OsRng);
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let secret = SecpFr::from(BigUint::from_bytes_be(&secret));
    let public_key = serialize_public_key_uncompressed(&(SECP_GEN * secret).into());
    let (x1, x2) = limbs_from_coordinate(&BASE64_STANDARD.encode(&public_key[1..33])).unwrap();
    let (y1, y2) = limbs_from_coordinate(&BASE64_STANDARD.encode(&public_key[33..])).unwrap();

    let credential = |extra: (&str, &str), binding| {
        let claims = COMMON
            .into_iter()
            .chain([extra])
            .map(|(name, value)| (name.to_owned(), Value::String(value.into())))
            .collect::<BTreeMap<_, _>>();
        let vc = issue(
            &mut OsRng,
            Value::Object(claims, ObjectId::None),
            &pk,
            &sk,
            ISSUER,
            KEY_ID,
            None,
            None,
            None,
            binding,
            None,
        )
        .unwrap();
        BbsRust {
            document: vc.document.to_string(),
            proof: vc.proof.to_string(),
            original_bbs: String::new(),
        }
    };
    let message = vec![42u8; 32];
    let signature = EcdsaSignature::new_prehashed(
        &mut OsRng,
        SecpFr::from(BigUint::from_bytes_be(&message)),
        secret,
    );
    let token = bbs_derive_claim_based_proof(ClaimBasedParams {
        vc1: credential(
            ("https://example.org/member_id", "8075600001"),
            Some((x1, x2, y1, y2)),
        ),
        dis1: vec![],
        vc2: credential((MEDICATION, "Atorvastatin"), None),
        dis2: vec![MEDICATION.into()],
        common: COMMON.iter().map(|(name, _)| name.to_string()).collect(),
        uncompressed_public_key: public_key,
        message: message.clone(),
        signature: serialize_signature(&signature),
        comm_key_secp_label: vec![],
        comm_key_tom_label: vec![],
        comm_key_bls_label: vec![],
        bpp_setup_label: vec![],
        issuer_pk: pk.clone(),
        issuer_id: ISSUER.into(),
        issuer_key_id: KEY_ID.into(),
        stack_size: 64 * 1024 * 1024,
        device_binding_type: DeviceBindingType::Native,
    })
    .unwrap();

    // BbsWalletFormat repeats the combined token for both DCQL query IDs.
    let response =
        json!({"vp_token": {"health-id": [&token], "e-prescription": [&token]}}).to_string();
    println!(
        "Native token: {} bytes, dual VP response: {} bytes",
        token.len(),
        response.len()
    );
    assert!(response.len() < 64 * 1024);

    let vp = Arc::new(
        BbsClaimBasedPresentationRust::parse(
            token,
            message,
            vec![],
            vec![],
            vec![],
            vec![],
            pk,
            ISSUER.into(),
            KEY_ID.into(),
        )
        .unwrap(),
    );
    vp.add_disclosure_requirement(vec![MEDICATION.into()])
        .unwrap();
    for (key, _) in COMMON {
        vp.add_equal_claims_requirement(key.into(), key.into())
            .unwrap();
    }
    vp.verify(2).unwrap();
}
