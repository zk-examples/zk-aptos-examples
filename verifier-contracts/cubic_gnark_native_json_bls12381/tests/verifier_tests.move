#[test_only]
module zk_aptos::CubicGnarkNativeJsonBlsVerifier_tests {
    use zk_aptos::CubicGnarkNativeJsonBlsVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"86731774268bf2a41450e1136d02e3836b47190c554bcfebda6b4479f4475391d287c3adcd9ea97d0ae26c4be0f65c84" }
    fun proof_b_bytes(): vector<u8> { x"b53c42c26661d3025a9c0c083655963adbd36e38a25c0aab6000a686b98aab7887faaf64319e35c0e4eee2b968009cea0eef12daa14b85f5af7c6285d82ccb97200fc53f6fb42f505043909333f07a349938487d7cc3383138077c176f7378fd" }
    fun proof_c_bytes(): vector<u8> { x"b2d0e3499bf2d3e56e3737160ba6f58ecfe33907f523630b550addacc00f963e069915029c94cddad2b772731d37fd72" }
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
