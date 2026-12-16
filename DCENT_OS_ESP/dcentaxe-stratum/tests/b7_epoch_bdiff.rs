#[path = "../src/bdiff.rs"]
mod bdiff;

#[test]
fn sha256d_bdiff_boundary() {
    for (difficulty, expected) in [
        (
            5.00000000000000000e-01,
            "00000000ffff0000000000000000000000000000000000000000000000000000",
        ),
        (
            1.00000000000000000e+00,
            "00000000ffff0000000000000000000000000000000000000000000000000000",
        ),
        (
            1.25000000000000000e+00,
            "00000000cccc0000000000000000000000000000000000000000000000000000",
        ),
        (
            1.70000000000000000e+01,
            "000000000f0f0000000000000000000000000000000000000000000000000000",
        ),
        (
            6.83514999999999986e+02,
            "00000000005fe11f95271c5c2844cea134b744a4f316745a6a80a58fc6ea593f",
        ),
        (
            1.68499666669691499e+66,
            "000000000000000000000000000000000000000000000000000000000000000f",
        ),
        (
            2.69599466671506398e+67,
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        assert_eq!(hex::encode(bdiff::target(difficulty)), expected);
    }
    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(bdiff::target(bad), [0; 32]);
    }
    // Neighbours of floor(bdiff1 / the binary64 value of 683.515).
    let target = bdiff::target(683.515);
    for (suffix, accepted) in [("3e", true), ("3f", true), ("40", false)] {
        let hash: [u8; 32] = hex::decode(format!(
            "00000000005fe11f95271c5c2844cea134b744a4f316745a6a80a58fc6ea59{suffix}"
        ))
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(bdiff::meets_target(&hash, &target), accepted);
    }
}

#[test]
fn production_header_comparison_includes_equality_and_uses_bitcoin_byte_order() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../dcentaxe-core/tests/data/genesis.json")).unwrap();
    let header: [u8; 80] = hex::decode(vector["header"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let hash: [u8; 32] = hex::decode(vector["hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(hash[31], 0x6f);
    for (last_byte, accepted) in [(0x6e, false), (0x6f, true), (0x70, true)] {
        let mut target = hash;
        target[31] = last_byte;
        assert_eq!(
            dcentaxe_stratum::work::full_header_difficulty_and_target(&header, &target).1,
            accepted
        );
    }
}
