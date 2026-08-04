#[test_only]
module zk_aptos::MultiplierBlsVerifier_tests {
    use zk_aptos::MultiplierBlsVerifier;
    use std::vector;

    fun proof_a_bytes(): vector<u8> { x"866e1e24c2509c7459cdac3bea7026e68aae8363d992054e5dc30cb3431b8ab6d9293809eb481118cbf5738da7254788" }
    fun proof_b_bytes(): vector<u8> { x"b5d1098632724a3ccba20b622f2fa9f79aa55a385dfb3f2e8e22d2e4f777bbf7467f815b0e1b1310bf8488fea88956e316055d53d3ac3a9147c56e9c28ac5134a724c6b91484ff97c1c2e03a93b09644df22fbac0e58e99e3ed0c93865e141c2" }
    fun proof_c_bytes(): vector<u8> { x"8e65579cd7fd379729ad9cb9db017a62be22177283ebd9a18fc8dec0256cc6e5df3ca3a331cb24a9f3383cba707e362d" }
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
