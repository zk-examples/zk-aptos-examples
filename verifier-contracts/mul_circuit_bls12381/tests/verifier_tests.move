#[test_only]
module zk_aptos::MulCircuitBlsVerifier_tests {
    use zk_aptos::MulCircuitBlsVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"9858bc38eafb248da099fa735b8fe069e87e01fa86fb9685c269a892cb65cf2990c4700a220575a398017537dbd99c57" }
    fun proof_b_bytes(): vector<u8> { x"ac572d1d0d37e9d0dc328d86575539c06778aae873ac4c9a630714b199124a4eff2ee6c33e21d2e4fe0a7f41877c450618fe0f42d4f25c826af7df76f564092d320c6174e021813efcc63b741ac22b1321bd6fe94de10e1cf994dd40d6b7909f" }
    fun proof_c_bytes(): vector<u8> { x"824d62e7b41de2eae787729631d4693fe4ae3842c83b1a189fc5a111f5dc45ba80a72c901f53cd9fd5619b599e17abca" }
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
