//! Threshold HPKE roundtrip conformance (`flywheel_connectors-angoc.11.6.1`).
//!
//! Exercises the four normative properties from
//! `docs/architecture/threshold_hpke_kem.md` against a real 2-of-3 FROST
//! DKG:
//!
//! 1. 2-of-3 encap/decap roundtrip (any 2-element subset of {1,2,3}
//!    recovers the plaintext — the golden fixture's roundtrip property),
//! 2. `t-1` shares fail with `InsufficientShares`,
//! 3. shares from different ciphertexts fail with `InconsistentShares`,
//! 4. share order does not affect the recovered plaintext.

use fcp_crypto::{
    FrostKeyPackage, FrostPublicKeyPackage, ThresholdHpkeError, ThresholdHpkePublicKey,
    combine_decap, decap_share, encap, encap_with_rng,
};
use rand::SeedableRng;

const INFO: &[u8] = b"z:work:ef72e";
const AAD: &[u8] = b"obj_id";
const PLAINTEXT: &[u8] = b"Hello mesh-threshold KEM!";

/// Deterministic 2-of-3 DKG (mirrors `threshold_owner_key_e2e`'s
/// `execute_dkg`; seeding keeps repeated runs stable).
fn execute_dkg_2_of_3() -> (BTreeMap<u16, FrostKeyPackage>, FrostPublicKeyPackage) {
    let max_signers: u16 = 3;
    let min_signers: u16 = 2;
    let mut round1_secrets = std::collections::BTreeMap::new();
    let mut round1_public = std::collections::BTreeMap::new();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x000f_61ce_5eed);

    for participant in 1..=max_signers {
        let (secret, package) =
            fcp_crypto::dkg_part1_with_rng(participant, max_signers, min_signers, &mut rng)
                .expect("dkg_part1");
        round1_secrets.insert(participant, secret);
        round1_public.insert(participant, package);
    }

    let mut round2_secrets = std::collections::BTreeMap::new();
    let mut inbound_round2: std::collections::BTreeMap<
        u16,
        std::collections::BTreeMap<u16, fcp_crypto::FrostDkgRound2Package>,
    > = (1..=max_signers)
        .map(|p| (p, std::collections::BTreeMap::new()))
        .collect();

    for participant in 1..=max_signers {
        let received = round1_public
            .iter()
            .filter(|(s, _)| **s != participant)
            .map(|(s, p)| (*s, p.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let (secret, outbound) =
            fcp_crypto::dkg_part2(round1_secrets.get(&participant).unwrap(), &received)
                .expect("dkg_part2");
        round2_secrets.insert(participant, secret);
        for (recipient, package) in outbound {
            inbound_round2
                .get_mut(&recipient)
                .unwrap()
                .insert(participant, package);
        }
    }

    let mut key_packages = std::collections::BTreeMap::new();
    let mut public_packages = std::collections::BTreeMap::new();
    for participant in 1..=max_signers {
        let received_round1 = round1_public
            .iter()
            .filter(|(s, _)| **s != participant)
            .map(|(s, p)| (*s, p.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let (key_package, public_package) = fcp_crypto::dkg_part3(
            round2_secrets.get(&participant).unwrap(),
            &received_round1,
            &inbound_round2[&participant],
        )
        .expect("dkg_part3");
        key_packages.insert(participant, key_package);
        public_packages.insert(participant, public_package);
    }

    // All participants must agree on the group public material.
    for (_, package) in public_packages.iter().skip(1) {
        assert_eq!(
            &public_packages[&1], package,
            "DKG participants must agree on the group public key package"
        );
    }

    (key_packages, public_packages[&1].clone())
}

use std::collections::BTreeMap;

#[test]
fn test_2_of_3_encap_decap_roundtrip() {
    let (key_packages, public_package) = execute_dkg_2_of_3();
    let public_key =
        ThresholdHpkePublicKey::from_frost_pkpkg(&public_package).expect("group key derivation");

    let ciphertext = encap(&public_key, INFO, PLAINTEXT, AAD).expect("encap");
    assert_eq!(
        ciphertext.ephemeral_pk.len(),
        32,
        "encapsulated key is 32 bytes"
    );

    // Every 2-element subset of {1, 2, 3} must recover the plaintext
    // (the golden fixture's roundtrip_property).
    for subset in [[1u16, 2u16], [1, 3], [2, 3]] {
        let shares: Vec<fcp_crypto::DecapShare> = subset
            .iter()
            .map(|p| decap_share(&key_packages[p], &ciphertext).expect("decap_share"))
            .collect();
        let recovered = combine_decap(&shares, 2, &ciphertext, INFO, AAD).expect("combine_decap");
        assert_eq!(
            recovered, PLAINTEXT,
            "subset {subset:?} must recover the plaintext"
        );
    }
}

#[test]
fn test_decap_with_only_t_minus_1_shares_fails() {
    let (key_packages, public_package) = execute_dkg_2_of_3();
    let public_key =
        ThresholdHpkePublicKey::from_frost_pkpkg(&public_package).expect("group key derivation");
    let ciphertext = encap(&public_key, INFO, PLAINTEXT, AAD).expect("encap");

    let single = vec![decap_share(&key_packages[&1], &ciphertext).expect("decap_share")];
    let error =
        combine_decap(&single, 2, &ciphertext, INFO, AAD).expect_err("t-1 shares MUST be rejected");
    assert!(
        matches!(
            error,
            fcp_crypto::CryptoError::ThresholdHpke(ThresholdHpkeError::InsufficientShares { .. })
        ),
        "expected InsufficientShares, got {error:?}"
    );

    // Zero shares likewise.
    let error =
        combine_decap(&[], 2, &ciphertext, INFO, AAD).expect_err("empty shares MUST be rejected");
    assert!(matches!(
        error,
        fcp_crypto::CryptoError::ThresholdHpke(ThresholdHpkeError::InsufficientShares { .. })
    ));
}

#[test]
fn test_decap_with_inconsistent_shares_fails() {
    let (key_packages, public_package) = execute_dkg_2_of_3();
    let public_key =
        ThresholdHpkePublicKey::from_frost_pkpkg(&public_package).expect("group key derivation");

    let ct_a = encap(&public_key, INFO, PLAINTEXT, AAD).expect("encap a");
    let ct_b = encap(&public_key, INFO, b"different plaintext", AAD).expect("encap b");

    let good = decap_share(&key_packages[&1], &ct_a).expect("decap_share a");
    let bad = decap_share(&key_packages[&2], &ct_b).expect("decap_share b");

    let error = combine_decap(&[good, bad], 2, &ct_a, INFO, AAD)
        .expect_err("mixed-ciphertext shares MUST be rejected");
    assert!(
        matches!(
            error,
            fcp_crypto::CryptoError::ThresholdHpke(ThresholdHpkeError::InconsistentShares)
        ),
        "expected InconsistentShares, got {error:?}"
    );
}

#[test]
fn test_decap_share_order_does_not_matter() {
    let (key_packages, public_package) = execute_dkg_2_of_3();
    let public_key =
        ThresholdHpkePublicKey::from_frost_pkpkg(&public_package).expect("group key derivation");
    let ciphertext = encap(&public_key, INFO, PLAINTEXT, AAD).expect("encap");

    let share_1 = decap_share(&key_packages[&1], &ciphertext).expect("decap_share 1");
    let share_2 = decap_share(&key_packages[&2], &ciphertext).expect("decap_share 2");

    let forward = combine_decap(
        &[share_1.clone(), share_2.clone()],
        2,
        &ciphertext,
        INFO,
        AAD,
    )
    .expect("forward order");
    let backward =
        combine_decap(&[share_2, share_1], 2, &ciphertext, INFO, AAD).expect("backward order");

    assert_eq!(forward, PLAINTEXT);
    assert_eq!(backward, PLAINTEXT);
    assert_eq!(forward, backward);
}

#[test]
fn deterministic_encap_is_reproducible_with_seeded_rng() {
    let (_key_packages, public_package) = execute_dkg_2_of_3();
    let public_key =
        ThresholdHpkePublicKey::from_frost_pkpkg(&public_package).expect("group key derivation");

    let mut rng_a = rand_chacha::ChaCha20Rng::seed_from_u64(42);
    let mut rng_b = rand_chacha::ChaCha20Rng::seed_from_u64(42);
    let ct_a = encap_with_rng(&public_key, INFO, PLAINTEXT, AAD, &mut rng_a).expect("encap a");
    let ct_b = encap_with_rng(&public_key, INFO, PLAINTEXT, AAD, &mut rng_b).expect("encap b");
    assert_eq!(ct_a, ct_b, "same seed MUST reproduce the same ciphertext");
}

#[test]
fn public_decap_rejects_torsion_inputs_from_struct_wire_and_serde() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use fcp_crypto::{CryptoError, ThresholdHpkeCiphertext};

    let (keys, _) = execute_dkg_2_of_3();
    let mut rejected = EIGHT_TORSION.iter()
        .map(|point| point.compress().to_bytes()).collect::<Vec<_>>();
    rejected.extend(EIGHT_TORSION.iter().skip(1).map(|torsion| {
        (ED25519_BASEPOINT_POINT + torsion).compress().to_bytes()
    }));
    let mut negative_identity = [0; 32];
    negative_identity[0] = 1;
    negative_identity[31] = 0x80;
    rejected.push(negative_identity);
    let mut unreduced_identity = [0xff; 32];
    unreduced_identity[0] = 0xee;
    unreduced_identity[31] = 0x7f;
    rejected.push(unreduced_identity);
    for ephemeral_pk in rejected {
        let direct = ThresholdHpkeCiphertext { ephemeral_pk, aead_body: vec![0; 16] };
        // from_bytes is a structural parser; cryptographic entry points must
        // validate even when a caller bypasses it with public fields or Serde.
        let wire = ThresholdHpkeCiphertext::from_bytes(&direct.to_bytes()).unwrap();
        let serde: ThresholdHpkeCiphertext =
            serde_json::from_value(serde_json::to_value(&direct).unwrap()).unwrap();
        for ct in [&direct, &wire, &serde] {
            assert!(matches!(decap_share(&keys[&1], ct), Err(CryptoError::HpkeFailed(_))),
                "an invalid public point must never produce a decap contribution");
        }
    }
}

#[test]
fn public_crypto_entry_points_enforce_body_bounds_after_deserialization() {
    use fcp_crypto::{CryptoError, ThresholdHpkeCiphertext};

    let (keys, public) = execute_dkg_2_of_3();
    let key = ThresholdHpkePublicKey::from_frost_pkpkg(&public).unwrap();
    let valid = encap(&key, INFO, PLAINTEXT, AAD).unwrap();
    let shares = [decap_share(&keys[&1], &valid).unwrap(), decap_share(&keys[&2], &valid).unwrap()];
    for length in [0, 15, 64 * 1024 + 1] {
        let direct = ThresholdHpkeCiphertext {
            ephemeral_pk: valid.ephemeral_pk, aead_body: vec![0; length],
        };
        let ct: ThresholdHpkeCiphertext =
            serde_json::from_value(serde_json::to_value(&direct).unwrap()).unwrap();
        assert!(matches!(decap_share(&keys[&1], &ct), Err(CryptoError::HpkeFailed(_))));
        assert!(matches!(combine_decap(&shares, 2, &ct, INFO, AAD), Err(CryptoError::HpkeFailed(_))));
    }
}

#[test]
fn empty_and_maximum_plaintexts_roundtrip_for_every_real_dkg_quorum() {
    use fcp_crypto::ThresholdHpkeCiphertext;

    let (keys, public) = execute_dkg_2_of_3();
    let key = ThresholdHpkePublicKey::from_frost_pkpkg(&public).unwrap();
    for length in [0, 64 * 1024 - 16] {
        let plaintext = vec![0x5a; length];
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x5a77);
        let ct = encap_with_rng(&key, INFO, &plaintext, AAD, &mut rng).unwrap();
        assert_eq!(ct.aead_body.len(), length + 16);
        assert_eq!(ThresholdHpkeCiphertext::from_bytes(&ct.to_bytes()).unwrap(), ct);
        for subset in [[1u16, 2], [1, 3], [2, 3]] {
            let shares = subset.iter().map(|id| decap_share(&keys[id], &ct).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(combine_decap(&shares, 2, &ct, INFO, AAD).unwrap(), plaintext);
        }
    }
}
