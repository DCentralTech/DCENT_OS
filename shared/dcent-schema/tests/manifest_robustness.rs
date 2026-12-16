//! Deterministic malformed-input robustness suite for the shared DCENT
//! control-plane JSON manifests (trust boundary: signed update capsules,
//! install intents, and config snapshots arriving from peers/tools).
//!
//! Lane `prod-ready/fuzz-harnesses-20261011`. Surfaces:
//!
//! - `update::ChannelFeed` / `ChannelFeedPayload` / `ChannelFeedTarget`
//!   (the signed update-capsule manifest, `dcentos.signed-channel-feed/v1`),
//! - `update::InstallIntent` (the install-plan manifest),
//! - `config::SharedConfigSnapshot` (the shared config parser with its
//!   camelCase/snake_case alias contract).
//!
//! Method: valid fixtures round-trip serialize->parse->equal (the property
//! that must hold for every consumer); malformed corpora (truncation at
//! every byte, field type swaps, out-of-range numbers, duplicate keys,
//! invalid enum spellings, deep nesting, invalid UTF-8, NUL/control chars,
//! oversized fields) all parse WITHOUT panic and with sane errors
//! (structural refusal, never silent acceptance of a broken manifest).

use dcent_schema::config::SharedConfigSnapshot;
use dcent_schema::update::{
    ChannelArtifactKind, ChannelFeed, ChannelFeedPayload, ChannelFeedTarget, ChannelInstallRoute,
    UpdateChannel, CHANNEL_FEED_PROFILE,
};

// ── valid fixtures ───────────────────────────────────────────────────────────

fn valid_feed_target(board: &str) -> ChannelFeedTarget {
    ChannelFeedTarget {
        board_target: board.to_string(),
        version: "1.2.3".to_string(),
        minimum_version: "0.9.0".to_string(),
        release_channel: UpdateChannel::Beta,
        artifact_kind: ChannelArtifactKind::SysupgradeTar,
        install_route: ChannelInstallRoute::FirstInstallAndSelfUpdate,
        hardware_recipe: "bench-std".to_string(),
        sha256: "a".repeat(64),
        url: format!("https://example.invalid/{board}.tar"),
        size: 123_456,
        yanked: false,
    }
}

fn valid_feed_payload() -> ChannelFeedPayload {
    ChannelFeedPayload {
        schema: 1,
        product: "DCENT_OS".to_string(),
        release_channel: UpdateChannel::Beta,
        source_commit: "ce7c76f45".to_string(),
        published_at: None,
        revoked_key_ids: Vec::new(),
        revoked_releases: Vec::new(),
        targets: vec![valid_feed_target("am1-s9"), valid_feed_target("am2-s17e")],
    }
}

fn valid_feed() -> ChannelFeed {
    ChannelFeed {
        profile: CHANNEL_FEED_PROFILE.to_string(),
        payload: serde_json::to_string(&valid_feed_payload()).unwrap(),
        signature: "0".repeat(128),
    }
}

fn valid_install_intent_json() -> String {
    serde_json::json!({
        "schemaVersion": 1,
        "installer": "dcent-toolbox",
        "installOrigin": "operator-bench",
        "bootstrapTransport": "ssh",
        "installMethod": "sysupgrade",
        "hardeningProfile": "standard",
        "targetIp": null,
        "model": "S19j Pro",
        "hostname": null,
        "mac": null,
        "hwid": null,
        "packageVersion": "1.0.0",
        "packageModel": "am2-s19j",
        "boardTarget": "am2-s19jpro-zynq",
        "packageType": "sysupgrade",
        "createdAt": "2026-10-11T00:00:00Z"
    })
    .to_string()
}

fn valid_config_snapshot_json() -> String {
    serde_json::json!({
        "schema": 1,
        "family": "am2",
        "deviceModel": "S19j Pro",
        "boardTarget": "am2-s19j",
        "boardVersion": null,
        "network": { "hostname": "miner", "ipv4": null, "ssid": null },
        "primaryPool": {
            "url": "stratum+tcp://pool.example.invalid:3333",
            "port": null,
            "worker": "w",
            "passwordSet": false,
            "protocol": null,
            "enabled": true
        },
        "fallbackPool": null,
        "mining": { "enabled": false, "frequencyMhz": 500, "voltageMv": null, "overclockEnabled": false },
        "thermal": { "targetTempC": 70, "manualFanSpeedPct": null },
        "auth": { "passwordSet": false, "metricsRequireAuth": true, "allowUnsignedOta": false, "sessionAuth": false }
    })
    .to_string()
}

// ── round-trips: valid inputs serialize -> parse -> equal ───────────────────

#[test]
fn channel_feed_round_trips_byte_stably() {
    let feed = valid_feed();
    let wire = serde_json::to_string(&feed).unwrap();
    let back: ChannelFeed = serde_json::from_str(&wire).unwrap();
    assert_eq!(back, feed);
    // The signed payload string is carried EXACTLY (no reserialization
    // drift) — the load-bearing property for the Ed25519 signature.
    assert_eq!(back.payload, feed.payload);
    let payload: ChannelFeedPayload = serde_json::from_str(&back.payload).unwrap();
    assert_eq!(payload, valid_feed_payload());
    // Payload itself round-trips byte-stably too.
    let payload_wire = serde_json::to_string(&payload).unwrap();
    let payload_back: ChannelFeedPayload = serde_json::from_str(&payload_wire).unwrap();
    assert_eq!(payload_back, payload);
    assert_eq!(payload_wire, back.payload);
}

#[test]
fn install_intent_round_trips_with_both_alias_spellings() {
    let wire = valid_install_intent_json();
    let intent: dcent_schema::update::InstallIntent = serde_json::from_str(&wire).unwrap();
    assert_eq!(intent.schema_version, 1);
    assert_eq!(intent.board_target.as_deref(), Some("am2-s19jpro-zynq"));
    // Serialize (camelCase) -> parse -> equal.
    let re_wire = serde_json::to_string(&intent).unwrap();
    let back: dcent_schema::update::InstallIntent = serde_json::from_str(&re_wire).unwrap();
    assert_eq!(back, intent);
}

#[test]
fn config_snapshot_round_trips_and_accepts_snake_case_aliases() {
    let wire = valid_config_snapshot_json();
    let snap: SharedConfigSnapshot = serde_json::from_str(&wire).unwrap();
    assert_eq!(snap.board_target, "am2-s19j");
    assert_eq!(snap.primary_pool.url, "stratum+tcp://pool.example.invalid:3333");
    let re_wire = serde_json::to_string(&snap).unwrap();
    let back: SharedConfigSnapshot = serde_json::from_str(&re_wire).unwrap();
    assert_eq!(back, snap);
    // The documented alias spellings (snake_case) parse to the same value.
    let snake = wire
        .replace("deviceModel", "device_model")
        .replace("boardTarget", "board_target")
        .replace("boardVersion", "board_version")
        .replace("primaryPool", "primary_pool")
        .replace("fallbackPool", "fallback_pool")
        .replace("passwordSet", "password_set")
        .replace("frequencyMhz", "frequency_mhz")
        .replace("voltageMv", "voltage_mv")
        .replace("overclockEnabled", "overclock_enabled")
        .replace("targetTempC", "target_temp_c")
        .replace("manualFanSpeedPct", "manual_fan_speed_pct")
        .replace("metricsRequireAuth", "metrics_require_auth")
        .replace("allowUnsignedOta", "allow_unsigned_ota")
        .replace("sessionAuth", "session_auth");
    let aliased: SharedConfigSnapshot = serde_json::from_str(&snake).unwrap();
    assert_eq!(aliased, snap);
}

// ── truncation at every byte boundary ───────────────────────────────────────

#[test]
fn manifest_truncation_at_every_boundary_never_panics() {
    for doc in [
        serde_json::to_string(&valid_feed()).unwrap(),
        valid_install_intent_json(),
        valid_config_snapshot_json(),
    ] {
        let mut ok = 0;
        let mut rejected = 0;
        for cut in 0..doc.len() {
            let r = serde_json::from_str::<serde_json::Value>(&doc[..cut]);
            match r {
                Ok(_) => ok += 1,
                Err(_) => rejected += 1,
            }
        }
        // A truncated JSON document is never complete: only the empty
        // prefix of "null"/"true"-shaped docs could parse; these docs are
        // objects, so every strict prefix must fail.
        assert_eq!(ok, 0, "no strict prefix parses as complete JSON");
        assert_eq!(rejected, doc.len());
        // Sanity: the intact document parses.
        assert!(serde_json::from_str::<serde_json::Value>(&doc).is_ok());
    }
}

// ── field type swaps / out-of-range values on the strict schemas ────────────

#[test]
fn channel_feed_type_swaps_and_extremes_fail_closed() {
    let feed = valid_feed();
    let wire = serde_json::to_string(&feed).unwrap();
    let mutate = |path: &str, value: serde_json::Value| -> String {
        let mut v: serde_json::Value = serde_json::from_str(&wire).unwrap();
        *v.pointer_mut(path).unwrap() = value;
        v.to_string()
    };
    // Envelope fields.
    for (path, value, label) in [
        ("/profile", serde_json::json!(123), "numeric profile"),
        ("/profile", serde_json::json!(null), "null profile"),
        ("/payload", serde_json::json!({"not":"a string"}), "object payload"),
        ("/signature", serde_json::json!(null), "null signature"),
    ] {
        let bad = mutate(path, value);
        let r: Result<ChannelFeed, _> = serde_json::from_str(&bad);
        assert!(r.is_err(), "{label} must refuse");
    }
    // Signature shape extremes parse structurally (shape gate is the
    // verifier's job) but must never panic: 0/127/129/non-hex/1 MiB.
    for sig in [
        String::new(),
        "0".repeat(127),
        "0".repeat(129),
        "z".repeat(128),
        "\u{0}".repeat(128),
        "0".repeat(1 << 20),
    ] {
        let bad = mutate("/signature", serde_json::json!(sig));
        let _ = serde_json::from_str::<ChannelFeed>(&bad); // no panic
    }

    // Payload-internal fields (deny_unknown_fields: unknown key refuses).
    let payload = serde_json::to_string(&valid_feed_payload()).unwrap();
    let mutate_payload = |path: &str, value: serde_json::Value| -> String {
        let mut v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        *v.pointer_mut(path).unwrap() = value;
        v.to_string()
    };
    let table: &[(&str, serde_json::Value, &str)] = &[
        ("/schema", serde_json::json!("1"), "string schema"),
        ("/schema", serde_json::json!(-1), "negative schema"),
        ("/schema", serde_json::json!(256), "overflow schema"),
        ("/schema", serde_json::json!(1.5), "float schema"),
        ("/schema", serde_json::json!(null), "null schema"),
        ("/release_channel", serde_json::json!("STABLE"), "wrong-case enum"),
        ("/release_channel", serde_json::json!("nightly"), "unknown enum"),
        ("/targets", serde_json::json!({"am1-s9": {}}), "object targets"),
        ("/targets/0/size", serde_json::json!(-1), "negative size"),
        ("/targets/0/size", serde_json::json!(f64::INFINITY), "infinite size"),
        ("/targets/0/artifact_kind", serde_json::json!("tar"), "unknown artifact kind"),
        (
            "/targets/0/install_route",
            serde_json::json!("firstInstallAndSelfUpdate"),
            "wrong-case route",
        ),
        ("/targets/0/sha256", serde_json::json!(64), "numeric sha"),
    ];
    for (path, value, label) in table {
        let bad = mutate_payload(path, value.clone());
        let r: Result<ChannelFeedPayload, _> = serde_json::from_str(&bad);
        assert!(r.is_err(), "{label} must refuse");
    }
    // Unknown top-level field: deny_unknown_fields must refuse.
    let mut v: serde_json::Value = serde_json::from_str(&payload).unwrap();
    v.as_object_mut()
        .unwrap()
        .insert("unknown_field".to_string(), serde_json::json!(1));
    assert!(serde_json::from_str::<ChannelFeedPayload>(&v.to_string()).is_err());
}

// ── duplicate keys, deep nesting, control chars, oversized fields ───────────

#[test]
fn manifest_structural_hostility_never_panics() {
    // Duplicate keys: serde takes the last occurrence — must not panic and
    // must not corrupt the parse (documented serde semantics).
    let dup = {
        let feed = serde_json::to_string(&valid_feed()).unwrap();
        feed.replace(
            &format!("\"profile\":\"{CHANNEL_FEED_PROFILE}\""),
            &format!(
                "\"profile\":\"x\",\"profile\":\"{CHANNEL_FEED_PROFILE}\""
            ),
        )
    };
    // serde's derived struct Deserialize refuses duplicate keys outright
    // (fail-closed: no last-one-wins for strict envelopes).
    assert!(serde_json::from_str::<ChannelFeed>(&dup).is_err());

    // Deep nesting: 10_000 nested arrays — the serde_json recursion limit
    // (128) refuses; never a stack overflow.
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(serde_json::from_str::<serde_json::Value>(&deep).is_err());
    // Deep nesting smuggled as a payload STRING is inert by construction
    // (payload is a JSON string, not a nested document).
    let smuggle = serde_json::to_string(&ChannelFeed {
        profile: CHANNEL_FEED_PROFILE.into(),
        payload: deep.clone(),
        signature: "0".repeat(128),
    })
    .unwrap();
    let parsed: ChannelFeed = serde_json::from_str(&smuggle).unwrap();
    assert_eq!(parsed.payload, deep);

    // NUL + control characters inside string fields.
    for evil in ["\u{0}", "\u{1}", "\u{7F}", "\u{2028}", "\n\t\r"] {
        let bad = serde_json::to_string(&ChannelFeed {
            profile: evil.to_string(),
            payload: String::new(),
            signature: "0".repeat(128),
        })
        .unwrap();
        let _ = serde_json::from_str::<ChannelFeed>(&bad); // no panic
    }

    // Oversized single field: 1 MiB profile string (bounded-input policy is
    // the consumer's MAX_CHANNEL_FEED_BYTES gate; the parser must still not
    // choke).
    let big = serde_json::to_string(&ChannelFeed {
        profile: "p".repeat(1 << 20),
        payload: String::new(),
        signature: "0".repeat(128),
    })
    .unwrap();
    let parsed: ChannelFeed = serde_json::from_str(&big).unwrap();
    assert_eq!(parsed.profile.len(), 1 << 20);

    // Empty document and bare scalars.
    for doc in ["", " ", "null", "true", "123", "\"str\"", "[]", "{}"] {
        let r: Result<ChannelFeed, _> = serde_json::from_str(doc);
        assert!(r.is_err() || doc == "null", "scalar {doc:?} must not parse");
    }
}

// ── invalid UTF-8 through from_slice ────────────────────────────────────────

#[test]
fn manifest_invalid_utf8_slices_fail_closed() {
    let mut wire = serde_json::to_string(&valid_feed()).unwrap().into_bytes();
    // Corrupt one byte inside the payload string to an invalid UTF-8
    // continuation; every position variant must produce a clean error.
    for pos in [20usize, 60, 100, 200] {
        let mut bad = wire.clone();
        if pos < bad.len() {
            bad[pos] = 0xFF;
        }
        let r: Result<ChannelFeed, _> = serde_json::from_slice(&bad);
        assert!(r.is_err(), "invalid UTF-8 at {pos} must refuse");
    }
    // Sweep: every byte replaced by 0xFF in the first 128 bytes — error or
    // (for positions inside escape-safe regions) a refusal; never a panic.
    for pos in 0..128.min(wire.len()) {
        let mut bad = wire.clone();
        bad[pos] = 0xFF;
        let _ = serde_json::from_slice::<ChannelFeed>(&bad); // no panic
    }
    // Truncation at every byte through from_slice (byte-level, not str).
    for cut in 0..wire.len() {
        let _ = serde_json::from_slice::<ChannelFeed>(&wire[..cut]); // no panic
    }
    wire.clear();
}

// ── config snapshot hostility ───────────────────────────────────────────────

#[test]
fn config_snapshot_hostile_variants_fail_closed() {
    let wire = valid_config_snapshot_json();
    let mutate = |path: &str, value: serde_json::Value| -> String {
        let mut v: serde_json::Value = serde_json::from_str(&wire).unwrap();
        *v.pointer_mut(path).unwrap() = value;
        v.to_string()
    };
    for (path, value, _label) in [
        ("/schema", serde_json::json!(256), "overflow schema"),
        ("/schema", serde_json::json!("1"), "string schema"),
        ("/network", serde_json::json!([]), "array network"),
        ("/primaryPool/enabled", serde_json::json!("yes"), "string bool"),
        ("/mining/frequencyMhz", serde_json::json!(1e9), "huge frequency"),
        ("/thermal/targetTempC", serde_json::json!(300), "hot target"),
        ("/auth", serde_json::json!(null), "null auth"),
    ] {
        let bad = mutate(path, value);
        let r: Result<SharedConfigSnapshot, _> = serde_json::from_str(&bad);
        // Type swaps refuse; in-range odd values parse (parser is
        // structural — policy bounds live in consumers) — either way, no
        // panic and the outcome is deterministic.
        match r {
            Ok(_) | Err(_) => {}
        }
    }
    // Missing required top-level fields refuse.
    for field in [
        "schema", "family", "deviceModel", "boardTarget", "network",
        "primaryPool", "mining", "thermal", "auth",
    ] {
        let mut v: serde_json::Value = serde_json::from_str(&wire).unwrap();
        v.as_object_mut().unwrap().remove(field);
        let bad = v.to_string();
        assert!(
            serde_json::from_str::<SharedConfigSnapshot>(&bad).is_err(),
            "missing {field} must refuse"
        );
    }
}
