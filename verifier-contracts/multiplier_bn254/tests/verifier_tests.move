#[test_only]
module zk_aptos::MultiplierBnVerifier_tests {
    use zk_aptos::MultiplierBnVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"d36c3fb01f3320f667674b371081e7e6a9a781f6f5b58a04281f5323d44ecf261a12094570bb2f31d50a2725fb2ec53301247a86355960927f9371f41891870b" }
    fun proof_b_bytes(): vector<u8> { x"e5aff1e533c09732f582fd80a59145fcc7a6a2f77b7b7772f9df8306963eea0b4286420e80edceb7cfa6936a4735aa8895d38e0806352bb06c060f88a51ed108ddf38f2e64cec3c1a047047b920a48b7b24c9e1aed6f533b066701baeeb7410653dbcc4f5b568a287dddca1333260ab88f57a63924503a2372224d3bd1f43118" }
    fun proof_c_bytes(): vector<u8> { x"ff01a376d42471135bb76b435757ad09218a967433dcf42413bcbb704712db10963968b12e2a3d38cb2e65215253dcdb762cb846e57bc28a6abfd9a9345b7001" }
    fun public_inputs_bytes(): vector<vector<u8>> { vector[
        x"2100000000000000000000000000000000000000000000000000000000000000",
    ] }
    fun invalid_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"0000000000000000000000000000000000000000000000000000000000000000",
    ] }
    fun noncanonical_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"010000f093f5e1439170b97948e833285d588181b64550b829a031e1724e6430",
    ] }
    fun modulus_plus_one_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"020000f093f5e1439170b97948e833285d588181b64550b829a031e1724e6430",
    ] }
    fun short_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"00000000000000000000000000000000000000000000000000000000000000",
    ] }
    fun long_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"000000000000000000000000000000000000000000000000000000000000000000",
    ] }

    #[test]
    fun test_valid_proof() {
        let ok = MultiplierBnVerifier::verify(
            public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
        assert!(ok, 1);
    }

    #[test]
    fun test_invalid_proof_fails() {
        let ok = MultiplierBnVerifier::verify(
            public_inputs_bytes(),
            proof_c_bytes(),
            proof_b_bytes(),
            proof_a_bytes(),
        );
        assert!(!ok, 1);
    }

    #[test]
    fun test_invalid_public_input_fails() {
        let public_inputs = public_inputs_bytes();
        if (vector::is_empty(&public_inputs)) {
            let proof_a = proof_a_bytes();
            if (!vector::is_empty(&proof_a)) {
                let first = *vector::borrow(&proof_a, 0);
                vector::pop_back(&mut proof_a);
                vector::push_back(&mut proof_a, first + 1);
            };
            let empty_public_inputs: vector<vector<u8>> = vector[];
            let ok = MultiplierBnVerifier::verify(
                empty_public_inputs,
                proof_a,
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        } else {
            let ok = MultiplierBnVerifier::verify(
                invalid_public_inputs_bytes(),
                proof_a_bytes(),
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        };
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBnVerifier)]
    fun test_scalar_modulus_is_rejected() {
        MultiplierBnVerifier::verify(
            noncanonical_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBnVerifier)]
    fun test_scalar_modulus_plus_one_is_rejected() {
        MultiplierBnVerifier::verify(
            modulus_plus_one_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBnVerifier)]
    fun test_short_scalar_is_rejected() {
        MultiplierBnVerifier::verify(
            short_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBnVerifier)]
    fun test_long_scalar_is_rejected() {
        MultiplierBnVerifier::verify(
            long_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }
}
