#[test_only]
module zk_aptos::MultiplierBnVerifier_tests {
    use zk_aptos::MultiplierBnVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"b9b986e30024b526649559d9e0ede7f0ec74a1abd62ed8d1fa0c2d03c7ecbe08af6ec0690460f0aa9a9fecbdb7c5e8e13bd23aef0570325427c11d6bb3ab3624" }
    fun proof_b_bytes(): vector<u8> { x"bbabf2284d900f8cd6e782e2f22a64101ce926fcbd6e7866980cea7e7d680428822e8f202c0cd7b7b0d801acb84cee81914f2b0946aed618149501801d1d222d0a53e3e6ab5c97853815735039506fea47d7d4d90845aaceeb12ab68916ce92204e1170cc97c8ad014e150f85a1626eb21a435e5f20a896e00985681a554bb2f" }
    fun proof_c_bytes(): vector<u8> { x"ec8fbc3f4e71d4fa0da4c2a0c5ffe3a42ef3c51490bf74237377c3fbb05128030d84606b9a8ea19e2baaae6430c2d8488a4426d003cf5b39f65d60390e4ddd17" }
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
