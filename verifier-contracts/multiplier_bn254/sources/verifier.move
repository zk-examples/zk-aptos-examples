module zk_aptos::MultiplierBnVerifier {
    use aptos_std::bn254_algebra::{
        Fr as Bn254Fr,
        FormatFrLsb as Bn254FormatFrLsb,
        FormatG1Uncompr as Bn254FormatG1Uncompr,
        FormatG2Uncompr as Bn254FormatG2Uncompr,
        G1 as Bn254G1,
        G2 as Bn254G2,
        Gt as Bn254Gt,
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

    public fun vk_fingerprint(): vector<u8> { x"c2afad8aa214ff8ccad36682f1121bcc455b4d72798372baabf877f2d1d07185" }

    fun vk_alpha_g1_bytes(): vector<u8> { x"d5d4bf0d97ec9235ab311d385c21b63ab1b54e425b968c9461e4f753d672732cf56ba0f37b4a815f8bc60af7af48c4c3ce04f7e184d04955f9edcfed18756704" }
    fun vk_beta_g2_bytes(): vector<u8> { x"231a0434dd5aa144fb9db26880d5e4d74baf9889bab041727afb1eb5b46d031ffe267f0642ffd8ec2f9c1ba35fe70310762a22e8d8cd0b5c3d878f8d2c5b5d19a3c971d590e3ffdf43b0d539c53ce428d1f75e1986b3f617539ed889e6de07024908590695b9cc6e96f6317bc300ab638aa05271fc5dfc6d6ab02b1746ab6e0b" }
    fun vk_gamma_g2_bytes(): vector<u8> { x"edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19aa7dfa6601cce64c7bd3430c69e7d1e38f40cb8d8071ab4aeb6d8cdba55ec8125b9722d1dcdaac55f38eb37033314bbc95330c69ad999eec75f05f58d0890609" }
    fun vk_delta_g2_bytes(): vector<u8> { x"d9b36cbab07f88f55553d90456255c3be867d35532ff532b594b42567ef7712ff80453dc3d2ea7910d01bd8e755f4e5cb03ae0fc7f8782291f541bfed35f5e0dd150d06a1baf0f1eb84f92f4b22a70af0c41212142d6ee9e07f5e4e3148a2a089961498bd1d6c87eb6c59ca6f24bf72e864d6116afd5e8979ba11aad6f1e0b15" }
    fun vk_gamma_abc_g1_bytes(): vector<vector<u8>> { vector[
        x"67cdfcb12b4f2d8acd9068b927ccce4ef2a9601f5079303fb841cb9626d5f220f2be00b2e55506d7f6ce6b2ca8ed3781b0e2888dc34405347c6a9d97410ed60e",
        x"6b277af80c02e9118ba7d85bebff7ce0195d35bf6cf303f1856720270399de069a822a532fcbf9694dc9e3fb96d4b01a67c62d56bdf270608e1268514b10772e",
    ] }

    fun vk_alpha_g1(): Element<Bn254G1> {
        deserialize_or_abort_bn254_g1(&vk_alpha_g1_bytes())
    }

    fun vk_beta_g2(): Element<Bn254G2> {
        deserialize_or_abort_bn254_g2(&vk_beta_g2_bytes())
    }

    fun vk_gamma_g2(): Element<Bn254G2> {
        deserialize_or_abort_bn254_g2(&vk_gamma_g2_bytes())
    }

    fun vk_delta_g2(): Element<Bn254G2> {
        deserialize_or_abort_bn254_g2(&vk_delta_g2_bytes())
    }

    fun vk_gamma_abc_g1(): vector<Element<Bn254G1>> {
        let result: vector<Element<Bn254G1>> = vector[];
        let bytes = vk_gamma_abc_g1_bytes();
        let idx = 0;
        while (idx < vector::length(&bytes)) {
            vector::push_back(
                &mut result,
                deserialize_or_abort_bn254_g1(vector::borrow(&bytes, idx)),
            );
            idx = idx + 1;
        };
        result
    }

    fun vk_gamma_abc_commitment(
        public_inputs: vector<vector<u8>>,
        ic: vector<Element<Bn254G1>>,
    ): (Element<Bn254G1>, bool) {
        if (vector::length(&public_inputs) + 1 != vector::length(&ic)) {
            return (zero<Bn254G1>(), false);
        };

        let acc = *vector::borrow(&ic, 0);
        if (!vector::is_empty(&public_inputs)) {
            let idx = 0;
            while (idx < vector::length(&public_inputs)) {
                let scalar = deserialize_or_abort_bn254_fr(vector::borrow(&public_inputs, idx));
                let points: vector<Element<Bn254G1>> = vector[];
                vector::push_back(&mut points, *vector::borrow(&ic, idx + 1));
                let scalars: vector<Element<Bn254Fr>> = vector[];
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
        let a = deserialize_or_abort_bn254_g1(&proof_a);
        let b = deserialize_or_abort_bn254_g2(&proof_b);
        let c = deserialize_or_abort_bn254_g1(&proof_c);

        let expected = pairing<Bn254G1, Bn254G2, Bn254Gt>(&vk_alpha_g1(), &vk_beta_g2());
        expected = add(&expected, &pairing<Bn254G1, Bn254G2, Bn254Gt>(&commitments, &vk_gamma_g2()));
        expected = add(&expected, &pairing<Bn254G1, Bn254G2, Bn254Gt>(&c, &vk_delta_g2()));

        let lhs = pairing<Bn254G1, Bn254G2, Bn254Gt>(&a, &b);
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

    fun deserialize_or_abort_bn254_g1(value: &vector<u8>): Element<Bn254G1> {
        let point = deserialize_element<Bn254G1, Bn254FormatG1Uncompr>(value);
        if (option::is_none(&point)) {
            abort EINVALID_PROOF;
        };
        let point = option::destroy_some(point);
        if (eq(&point, &zero<Bn254G1>())) {
            abort EINVALID_PROOF;
        };
        point
    }

    fun deserialize_or_abort_bn254_g2(value: &vector<u8>): Element<Bn254G2> {
        let point = deserialize_element<Bn254G2, Bn254FormatG2Uncompr>(value);
        if (option::is_none(&point)) {
            abort EINVALID_PROOF;
        };
        let point = option::destroy_some(point);
        if (eq(&point, &zero<Bn254G2>())) {
            abort EINVALID_PROOF;
        };
        point
    }

    fun deserialize_or_abort_bn254_fr(value: &vector<u8>): Element<Bn254Fr> {
        let scalar = deserialize_element<Bn254Fr, Bn254FormatFrLsb>(value);
        if (option::is_none(&scalar)) {
            abort EINVALID_PROOF;
        };
        option::destroy_some(scalar)
    }
}
