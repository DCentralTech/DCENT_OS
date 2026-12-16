use super::verify_with_public_input;

#[test]
fn esp_signature_binds_schema2_update_before_trial_admission() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../dcentaxe-core/tests/data/schema2-public-vector.json"
    ))
    .unwrap();
    let field = |k: &str| v[k].as_str().unwrap();
    let size = v["size"].as_u64().unwrap() as usize;
    let check = |target, model, version, len, digest, id| {
        verify_with_public_input(
            field("public"),
            Some(field("key_id")),
            target,
            model,
            version,
            len,
            digest,
            id,
            field("signature"),
        )
    };
    for (target, model, version, len, digest, id, ok) in [
        (
            field("board_target"),
            field("device_model"),
            field("version"),
            size,
            field("sha256"),
            field("key_id"),
            true,
        ),
        (
            "bitaxe-max",
            field("device_model"),
            field("version"),
            size,
            field("sha256"),
            field("key_id"),
            false,
        ),
        (
            field("board_target"),
            "bitaxeMax",
            field("version"),
            size,
            field("sha256"),
            field("key_id"),
            false,
        ),
        (
            field("board_target"),
            field("device_model"),
            "0.3.3",
            size,
            field("sha256"),
            field("key_id"),
            false,
        ),
        (
            field("board_target"),
            field("device_model"),
            field("version"),
            size + 1,
            field("sha256"),
            field("key_id"),
            false,
        ),
        (
            field("board_target"),
            field("device_model"),
            field("version"),
            size,
            "ff",
            field("key_id"),
            false,
        ),
        (
            field("board_target"),
            field("device_model"),
            field("version"),
            size,
            field("sha256"),
            "wrong-role",
            false,
        ),
    ] {
        assert_eq!(check(target, model, version, len, digest, id).is_ok(), ok);
    }
}
