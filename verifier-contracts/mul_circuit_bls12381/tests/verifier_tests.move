#[test_only]
module zk_aptos::MulCircuitBlsVerifier_tests {
    use zk_aptos::MulCircuitBlsVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"b8bc81b919eeb163b022bf593c365e4ef67cd0e71bfddc02dfc775933b8d15b0c7f65bda816755977d54adba9ed1870a" }
    fun proof_b_bytes(): vector<u8> { x"99ae334edc516770fa8a40fbc1d9ed13e44697f22ce806852b6aeec8d8320783b6a95458024189b829336731ef08c3e00f8682d1cd1c114313664352a813ff16ec74228394441c5bdf1259ac42b26ca7a833938de79cb264785b676b154dc508" }
    fun proof_c_bytes(): vector<u8> { x"85ea24dbf336c34c2001cea3ae16a0f4d88908e862710cfc9e4b7f89478dc39da909428527e94a63289507063cb81311" }
    fun public_inputs_bytes(): vector<vector<u8>> { vector[
        x"0100000001000000000000000000000000000000000000000000000000000000",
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
        let ok = MulCircuitBlsVerifier::verify(
            public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
        assert!(ok, 1);
    }

    #[test]
    fun test_invalid_proof_fails() {
        let ok = MulCircuitBlsVerifier::verify(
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
            let ok = MulCircuitBlsVerifier::verify(
                empty_public_inputs,
                proof_a,
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        } else {
            let ok = MulCircuitBlsVerifier::verify(
                invalid_public_inputs_bytes(),
                proof_a_bytes(),
                proof_b_bytes(),
                proof_c_bytes(),
            );
            assert!(!ok, 1);
        };
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MulCircuitBlsVerifier)]
    fun test_scalar_modulus_is_rejected() {
        MulCircuitBlsVerifier::verify(
            noncanonical_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MulCircuitBlsVerifier)]
    fun test_scalar_modulus_plus_one_is_rejected() {
        MulCircuitBlsVerifier::verify(
            modulus_plus_one_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MulCircuitBlsVerifier)]
    fun test_short_scalar_is_rejected() {
        MulCircuitBlsVerifier::verify(
            short_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }

    #[test]
    #[expected_failure(abort_code = 1, location = zk_aptos::MulCircuitBlsVerifier)]
    fun test_long_scalar_is_rejected() {
        MulCircuitBlsVerifier::verify(
            long_public_inputs_bytes(),
            proof_a_bytes(),
            proof_b_bytes(),
            proof_c_bytes(),
        );
    }
}
