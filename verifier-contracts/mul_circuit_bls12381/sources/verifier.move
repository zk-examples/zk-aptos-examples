module zk_aptos::MulCircuitBlsVerifier {
    use aptos_std::bls12381_algebra::{
        Fr,
        FormatFrLsb as Bls12381FormatFrLsb,
        FormatG1Compr as Bls12381FormatG1Compr,
        FormatG2Compr as Bls12381FormatG2Compr,
        G1 as Bls12381G1,
        G2 as Bls12381G2,
        Gt as Bls12381Gt,
    };
    use aptos_std::crypto_algebra::{
        deserialize as deserialize_element,
        Element,
        add,
        eq,
        multi_scalar_mul,
        pairing,
        zero,
    };
    use std::option;
    use std::vector;

    const EINVALID_PROOF: u64 = 1;

    public fun vk_fingerprint(): vector<u8> { x"dcc21c0e0368fc204f14de63e04463f5ea6e2d66a7d1cb109463738f8709cc2c" }

    fun vk_alpha_g1_bytes(): vector<u8> { x"b488d3ee591634b93a5171871ef8181e40042c253e4e626a56c88fc1ca014a30bffcd93da2929046eb64107c92186111" }
    fun vk_beta_g2_bytes(): vector<u8> { x"b29b77f8c204c626df2fdfcfcdfd69b76acc36759d45b122d44dba2ef2a900d9f7d77aa6ffc67941f9804c80d2aae87617dc6c76baa88b6c4732b661468c1bf2749bae5754463a66889dca50e97969ed5ab7d623699fb7e9a7a15d430862443b" }
    fun vk_gamma_g2_bytes(): vector<u8> { x"a872a453c200fa0c6e6f9f4db94ce585fcf42a62658364ef4f0c81d5ff8a011fd82befbb46b386d2cda0ba4021baaf05014f27a1fc3cbc0b64bcaab6e3d5cea9c6bf6293d77e8313fda9dce4d355548d4ae59af128eb907a664ac3787faf8821" }
    fun vk_delta_g2_bytes(): vector<u8> { x"b35692ceb4ca920eaef5e1785ea1b6525b6b6763d498ff34e347bb82fd2d6166d5cbef4cf86ccd61a14a05397bca69620f5e077509124daad6b323da6e709f1cfc62e9f68519ff5e9595e6d4678e9ae68d86b3f50735fe407368d73fbda61f73" }
    fun vk_gamma_abc_g1_bytes(): vector<vector<u8>> { vector[
        x"848a0dbf1ae65b4f73602513c142cf7f601e7644016d2a285101059775a92339941837362cd0563bad4c308edc1ef0d6",
        x"b58f5ae5fb6caab46010f6b2c8310c2c495d1039b7bc0def658940df2b80f20b02ba9dc1b2331b8ba1cb14396814966c",
    ] }

    fun vk_alpha_g1(): Element<Bls12381G1> {
        deserialize_or_abort_bls12381_g1(&vk_alpha_g1_bytes())
    }

    fun vk_beta_g2(): Element<Bls12381G2> {
        deserialize_or_abort_bls12381_g2(&vk_beta_g2_bytes())
    }

    fun vk_gamma_g2(): Element<Bls12381G2> {
        deserialize_or_abort_bls12381_g2(&vk_gamma_g2_bytes())
    }

    fun vk_delta_g2(): Element<Bls12381G2> {
        deserialize_or_abort_bls12381_g2(&vk_delta_g2_bytes())
    }

    fun vk_gamma_abc_g1(): vector<Element<Bls12381G1>> {
        let result: vector<Element<Bls12381G1>> = vector[];
        let bytes = vk_gamma_abc_g1_bytes();
        let idx = 0;
        while (idx < vector::length(&bytes)) {
            vector::push_back(
                &mut result,
                deserialize_or_abort_bls12381_g1(vector::borrow(&bytes, idx)),
            );
            idx = idx + 1;
        };
        result
    }

    fun vk_gamma_abc_commitment(
        public_inputs: vector<vector<u8>>,
        ic: vector<Element<Bls12381G1>>,
    ): (Element<Bls12381G1>, bool) {
        if (vector::length(&public_inputs) + 1 != vector::length(&ic)) {
            return (zero<Bls12381G1>(), false);
        };

        let acc = *vector::borrow(&ic, 0);
        if (!vector::is_empty(&public_inputs)) {
            let idx = 0;
            while (idx < vector::length(&public_inputs)) {
                let scalar = deserialize_or_abort_bls12381_fr(vector::borrow(&public_inputs, idx));
                let points: vector<Element<Bls12381G1>> = vector[];
                vector::push_back(&mut points, *vector::borrow(&ic, idx + 1));
                let scalars: vector<Element<Fr>> = vector[];
                vector::push_back(&mut scalars, scalar);
                let scaled = multi_scalar_mul(&points, &scalars);
                acc = add(&acc, &scaled);
                idx = idx + 1;
            };
        };
        (acc, true)
    }

    public fun verify(
        public_inputs: vector<vector<u8>>,
        proof_a: vector<u8>,
        proof_b: vector<u8>,
        proof_c: vector<u8>,
    ): bool {
        let ic = vk_gamma_abc_g1();
        let (commitments, valid_inputs) = vk_gamma_abc_commitment(public_inputs, ic);
        if (!valid_inputs) {
            return false;
        };
        let a = deserialize_or_abort_bls12381_g1(&proof_a);
        let b = deserialize_or_abort_bls12381_g2(&proof_b);
        let c = deserialize_or_abort_bls12381_g1(&proof_c);

        let expected = pairing<Bls12381G1, Bls12381G2, Bls12381Gt>(&vk_alpha_g1(), &vk_beta_g2());
        expected = add(&expected, &pairing<Bls12381G1, Bls12381G2, Bls12381Gt>(&commitments, &vk_gamma_g2()));
        expected = add(&expected, &pairing<Bls12381G1, Bls12381G2, Bls12381Gt>(&c, &vk_delta_g2()));

        let lhs = pairing<Bls12381G1, Bls12381G2, Bls12381Gt>(&a, &b);
        eq(&lhs, &expected)
    }

    public entry fun verify_entry(
        _signer: &signer,
        public_inputs: vector<vector<u8>>,
        proof_a: vector<u8>,
        proof_b: vector<u8>,
        proof_c: vector<u8>,
    ) {
        assert!(verify(public_inputs, proof_a, proof_b, proof_c), EINVALID_PROOF);
    }

    fun deserialize_or_abort_bls12381_g1(value: &vector<u8>): Element<Bls12381G1> {
        let point = deserialize_element<Bls12381G1, Bls12381FormatG1Compr>(value);
        if (option::is_none(&point)) {
            abort EINVALID_PROOF;
        };
        let point = option::destroy_some(point);
        if (eq(&point, &zero<Bls12381G1>())) {
            abort EINVALID_PROOF;
        };
        point
    }

    fun deserialize_or_abort_bls12381_g2(value: &vector<u8>): Element<Bls12381G2> {
        let point = deserialize_element<Bls12381G2, Bls12381FormatG2Compr>(value);
        if (option::is_none(&point)) {
            abort EINVALID_PROOF;
        };
        let point = option::destroy_some(point);
        if (eq(&point, &zero<Bls12381G2>())) {
            abort EINVALID_PROOF;
        };
        point
    }

    fun deserialize_or_abort_bls12381_fr(value: &vector<u8>): Element<Fr> {
        let scalar = deserialize_element<Fr, Bls12381FormatFrLsb>(value);
        if (option::is_none(&scalar)) {
            abort EINVALID_PROOF;
        };
        option::destroy_some(scalar)
    }
}
