#[test_only]
module zk_aptos::MultiplierBlsVerifier_tests {
    use zk_aptos::MultiplierBlsVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"80c284e255d2adf4368f05cc1026c3a10887516d30828d59811c17583fda6a687677eadcf4f71fd880d55f2ad88841bf" }
    fun proof_b_bytes(): vector<u8> { x"8494bac7ff2235aab55959851a4f321aed4244ef24f2efa89a65caad7e5051c04d726d53c1c490a1f1e35d4c2d8e20691016abc8c44a3731e3318c9e81bd3380c57265ca15fd837ac217987d654822c24918e30ba1af9dbe332c26abadf52f58" }
    fun proof_c_bytes(): vector<u8> { x"b4ccad7e256df6a5230ea0b76c790edc2d71e0221736f3d9884b5914c598a8799e65f74dfb891378d097b933df4369d0" }
    fun public_inputs_bytes(): vector<vector<u8>> { vector[
        x"2100000000000000000000000000000000000000000000000000000000000000",
    ] }
    fun invalid_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"0000000000000000000000000000000000000000000000000000000000000000",
    ] }
    fun noncanonical_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73",
    ] }
    fun modulus_plus_one_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"02000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73",
    ] }
    fun short_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"00000000000000000000000000000000000000000000000000000000000000",
    ] }
    fun long_public_inputs_bytes(): vector<vector<u8>> { vector[
        x"000000000000000000000000000000000000000000000000000000000000000000",
    ] }

    #[test]
    fun test_valid_proof() {
        let ok = MultiplierBlsVerifier::verify(
            public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
        assert!(ok, 1);
    }

    #[test]
    fun test_invalid_proof_fails() {
        let ok = MultiplierBlsVerifier::verify(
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
            let ok = MultiplierBlsVerifier::verify(
                empty_public_inputs,
                proof_a,
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        } else {
            let ok = MultiplierBlsVerifier::verify(
                invalid_public_inputs_bytes(),
                proof_a_bytes(),
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        };
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBlsVerifier)]
    fun test_scalar_modulus_is_rejected() {
        MultiplierBlsVerifier::verify(
            noncanonical_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBlsVerifier)]
    fun test_scalar_modulus_plus_one_is_rejected() {
        MultiplierBlsVerifier::verify(
            modulus_plus_one_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBlsVerifier)]
    fun test_short_scalar_is_rejected() {
        MultiplierBlsVerifier::verify(
            short_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MultiplierBlsVerifier)]
    fun test_long_scalar_is_rejected() {
        MultiplierBlsVerifier::verify(
            long_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }
}
