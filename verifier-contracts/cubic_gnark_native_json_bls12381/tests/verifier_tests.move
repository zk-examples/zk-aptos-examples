#[test_only]
module zk_aptos::CubicGnarkNativeJsonBlsVerifier_tests {
    use zk_aptos::CubicGnarkNativeJsonBlsVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"ac2078d0c51a1c49862b67fdfdaa23ea6c8b31dfa049fe67f9cf20a740385052b51beb621bdf3f2ca99c8f30cbc6fc4a" }
    fun proof_b_bytes(): vector<u8> { x"98eaae34d01fd159c672c8672c59f9b534e2f720205f20433fca458995d9b215a0b60eca51005a97f33703d64514c10b12f22f2b85a23a306155d426056f6b78dd8f843509d4f479c2e8824de37c1cea53c79b3c76160b22e6d156adaba53fda" }
    fun proof_c_bytes(): vector<u8> { x"92f1737136c3d7e1184a3ffcd01dbcabb8194bd035eca49fa484932e101e73970f239975ebbb174bac7e60937c832ea6" }
    fun public_inputs_bytes(): vector<vector<u8>> { vector[
        x"2300000000000000000000000000000000000000000000000000000000000000",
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
        let ok = CubicGnarkNativeJsonBlsVerifier::verify(
            public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
        assert!(ok, 1);
    }

    #[test]
    fun test_invalid_proof_fails() {
        let ok = CubicGnarkNativeJsonBlsVerifier::verify(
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
            let ok = CubicGnarkNativeJsonBlsVerifier::verify(
                empty_public_inputs,
                proof_a,
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        } else {
            let ok = CubicGnarkNativeJsonBlsVerifier::verify(
                invalid_public_inputs_bytes(),
                proof_a_bytes(),
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        };
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::CubicGnarkNativeJsonBlsVerifier)]
    fun test_scalar_modulus_is_rejected() {
        CubicGnarkNativeJsonBlsVerifier::verify(
            noncanonical_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::CubicGnarkNativeJsonBlsVerifier)]
    fun test_scalar_modulus_plus_one_is_rejected() {
        CubicGnarkNativeJsonBlsVerifier::verify(
            modulus_plus_one_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::CubicGnarkNativeJsonBlsVerifier)]
    fun test_short_scalar_is_rejected() {
        CubicGnarkNativeJsonBlsVerifier::verify(
            short_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::CubicGnarkNativeJsonBlsVerifier)]
    fun test_long_scalar_is_rejected() {
        CubicGnarkNativeJsonBlsVerifier::verify(
            long_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }
}
