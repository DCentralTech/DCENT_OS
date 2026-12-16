//! Authenticated update discovery. Feed selection is not installation authority:
//! the downloaded package still needs the existing local policy and OTA checks.
use std::collections::BTreeSet;

use dcent_schema::update::{
    ChannelArtifactKind, ChannelFeed, ChannelFeedPayload, ChannelFeedTarget, ChannelInstallRoute,
    UpdateChannel, CHANNEL_FEED_PROFILE, CHANNEL_FEED_SCHEMA, MAX_CHANNEL_FEED_BYTES,
    MAX_CHANNEL_FEED_TARGETS,
};
use semver::Version;
use sha2::{Digest, Sha256};

const MAX_PUBLISHED_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub(crate) const MAX_REMOTE_UPDATE_BYTES: u64 = 512 * 1024 * 1024;

pub(crate) struct VerifiedChannelFeed {
    payload: ChannelFeedPayload,
    sha256: String,
}

impl VerifiedChannelFeed {
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    /// OTA-8: the OPTIONAL publish timestamp, exposed for FORENSIC LOGGING
    /// only. No selection, replay or downgrade decision may read this — the
    /// monotone version floor is and remains the freshness oracle.
    pub(crate) fn published_at(&self) -> Option<&str> {
        self.payload.published_at.as_deref()
    }

    pub(crate) fn select_update(
        &self,
        board: &str,
        current_version: &str,
        hardware_recipe: &str,
    ) -> Result<&ChannelFeedTarget, String> {
        let current = version(current_version)?;
        let target = self
            .payload
            .targets
            .iter()
            .find(|row| row.board_target == board)
            .ok_or("This channel has no release for the exact installed board.")?;
        if target.hardware_recipe != hardware_recipe {
            return Err("The release does not match the installed hardware recipe.".into());
        }
        if target.artifact_kind != ChannelArtifactKind::SysupgradeTar
            || !matches!(
                target.install_route,
                ChannelInstallRoute::FirstInstallAndSelfUpdate
                    | ChannelInstallRoute::SelfUpdateOnly
            )
        {
            return Err(
                "This release requires its external-media or operator install route.".into(),
            );
        }
        if target.size > MAX_REMOTE_UPDATE_BYTES {
            return Err("The release exceeds the in-device download size limit.".into());
        }
        if version(&target.minimum_version)?
            .cmp_precedence(&current)
            .is_gt()
        {
            return Err(
                "The installed version is older than this release's minimum update version.".into(),
            );
        }
        match version(&target.version)?.cmp_precedence(&current) {
            // A signature-valid but OLDER feed is a replay, not an update: the
            // distinct refusal separates "replayed channel cannot downgrade"
            // from "already up to date" (same sentence shape as the media-
            // route refusal above; the write path re-checks via
            // assess_rollback with allow_downgrade=false).
            std::cmp::Ordering::Less => {
                return Err(
                    "This signed release is older than the installed version; a replayed channel cannot downgrade. Use first-install media to change versions deliberately."
                        .into(),
                );
            }
            std::cmp::Ordering::Equal => {
                return Err("No newer release is available for this board.".into());
            }
            std::cmp::Ordering::Greater => {}
        }
        Ok(target)
    }
}

pub(crate) fn verify(raw: &[u8], channel: UpdateChannel) -> Result<VerifiedChannelFeed, String> {
    // A2: try-list verify (ordered, first success) over the bounded
    // compiled key list — the rotation overlap window. Single-key pins
    // behave exactly as before.
    let keys = crate::ota_signature::compiled_manifest_public_key_hexes()
        .ok_or("This image has no trusted release key for channel updates.")?;
    let mut last_error =
        String::from("This image has no trusted release key for channel updates.");
    for key in keys {
        match verify_with_key(raw, channel, &decode_hex::<32>(key)?) {
            Ok(feed) => return Ok(feed),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

pub(crate) fn check_package_identity(
    authority: &crate::ota_signature::AuthorizedSysupgrade,
    target: &ChannelFeedTarget,
) -> Result<(), String> {
    if authority.board_target() != target.board_target || authority.version() != target.version {
        return Err(
            "Authenticated package target/version differs from the selected channel release".into(),
        );
    }
    Ok(())
}

pub(crate) fn verify_with_key(
    raw: &[u8],
    channel: UpdateChannel,
    key: &[u8; 32],
) -> Result<VerifiedChannelFeed, String> {
    if raw.is_empty() || raw.len() > MAX_CHANNEL_FEED_BYTES {
        return Err("Channel feed exceeds the input size limit.".into());
    }
    // Deserialize into strict structs directly: converting through Value would
    // discard duplicate fields before signature-authority validation.
    let envelope: ChannelFeed = serde_json::from_slice(raw)
        .map_err(|_| "Channel feed envelope is malformed or has unknown/duplicate fields.")?;
    if envelope.profile != CHANNEL_FEED_PROFILE || envelope.payload.is_empty() {
        return Err("Unsupported channel feed profile.".into());
    }
    let signature = decode_hex::<64>(&envelope.signature)?;
    crate::ota_signature::verify_manifest_signature_with_explicit_pubkey(
        envelope.payload.as_bytes(),
        &signature,
        key,
    )?;
    let payload: ChannelFeedPayload = serde_json::from_str(&envelope.payload)
        .map_err(|_| "Signed channel payload is malformed or has unknown/duplicate fields.")?;
    if payload.schema != CHANNEL_FEED_SCHEMA
        || payload.product != "DCENT_OS"
        || payload.release_channel != channel
        || payload.targets.is_empty()
        || payload.targets.len() > MAX_CHANNEL_FEED_TARGETS
    {
        return Err("Channel payload product, channel, schema or target count is invalid.".into());
    }
    if !matches!(payload.source_commit.len(), 40 | 64) || !lower_hex(&payload.source_commit) {
        return Err("Channel feed requires an exact source commit.".into());
    }
    // OTA-8 (2026-11-05): the optional publish timestamp is SIGNED content,
    // so its shape is admitted here (bounded printable ASCII — this is not a
    // trust decision, it is the same signed-field hygiene every other field
    // gets). Consumers only LOG it; the version floor stays the oracle.
    if let Some(published_at) = &payload.published_at {
        if published_at.is_empty()
            || published_at.len() > 64
            || !published_at
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        {
            return Err("Channel feed published_at must be bounded printable text.".into());
        }
    }
    let mut boards = BTreeSet::new();
    for target in &payload.targets {
        if !board_token(&target.board_target)
            || !boards.insert(&target.board_target)
            || target.release_channel != channel
        {
            return Err(
                "Channel feed contains a duplicate, malformed or foreign-channel board.".into(),
            );
        }
        if !matches!(
            target.hardware_recipe.as_str(),
            "board-default" | "am2-s19j-xil-loki"
        ) || (target.hardware_recipe == "am2-s19j-xil-loki"
            && target.board_target != "am2-s19j")
        {
            return Err("Channel feed hardware recipe is not bound to its exact board.".into());
        }
        if target.size == 0 || target.size > MAX_PUBLISHED_ARTIFACT_BYTES {
            return Err("Channel artifact size is outside the published artifact bound.".into());
        }
        decode_hex::<32>(&target.sha256)?;
        artifact_url(&target.url)?;
        if version(&target.minimum_version)?
            .cmp_precedence(&version(&target.version)?)
            .is_gt()
        {
            return Err("Channel release version is older than its minimum update version.".into());
        }
    }
    Ok(VerifiedChannelFeed {
        payload,
        sha256: format!("{:x}", Sha256::digest(raw)),
    })
}

#[cfg(test)]
pub(super) fn test_verify(
    raw: &[u8],
    channel: UpdateChannel,
    key: &[u8; 32],
) -> Result<VerifiedChannelFeed, String> {
    verify_with_key(raw, channel, key)
}

pub(crate) fn artifact_url(raw: &str) -> Result<reqwest::Url, String> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw
            .bytes()
            .any(|byte| !byte.is_ascii() || byte <= b' ' || byte == 0x7f || byte == b'\\')
    {
        return Err("Release URL must be a bounded HTTPS URL without whitespace.".into());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| "Release URL is malformed.")?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.query().is_some()
    {
        return Err("Release URL requires HTTPS without credentials, query or fragment.".into());
    }
    Ok(parsed)
}

/// Deadness probe for the retained-stage sweep (OTA-ADV A3b): the pinned
/// board row of a retained stage, WITHOUT select_update's side-refusals —
/// route/recipe mismatches are not proof of deadness, only version order is.
pub(crate) fn pinned_board_version<'a>(
    feed: &'a VerifiedChannelFeed,
    board: &str,
) -> Option<&'a str> {
    feed.payload
        .targets
        .iter()
        .find(|row| row.board_target == board)
        .map(|row| row.version.as_str())
}

/// A3b deadness order: pinned strictly older than the running version.
/// Parse failures are "not older" (fail-closed for the sweep).
pub(crate) fn pinned_older_than(pinned: &str, running: &str) -> bool {
    match (version(pinned), version(running)) {
        (Ok(pinned), Ok(running)) => pinned.cmp_precedence(&running).is_lt(),
        _ => false,
    }
}

fn version(raw: &str) -> Result<Version, String> {
    if raw.is_empty() || raw.len() > 128 {
        return Err("Release version exceeds the input bound.".into());
    }
    let value =
        Version::parse(raw).map_err(|_| "Release version must use semantic version syntax.")?;
    // Build metadata does not establish precedence and cannot create an update
    // from otherwise equal versions. Require the producer's canonical spelling.
    if value.to_string() != raw {
        return Err("Release version is not canonical.".into());
    }
    Ok(value)
}

fn board_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 96
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn lower_hex(raw: &str) -> bool {
    raw.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn decode_hex<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    if raw.len() != N * 2 || !lower_hex(raw) {
        return Err(
            "Channel signature, key or digest has an invalid lowercase hex encoding.".into(),
        );
    }
    let mut decoded = [0; N];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16)
            .map_err(|_| "Invalid channel hex encoding.")?;
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const FIXTURE: &[u8] =
        include_bytes!("../../../../shared/dcent-schema/tests/fixtures/channel_feed.json");
    const PUBLIC_KEY: &str =
        include_str!("../../../../shared/dcent-schema/tests/fixtures/channel_feed_public_key.txt");

    fn fixture() -> VerifiedChannelFeed {
        verify_with_key(
            FIXTURE,
            UpdateChannel::Beta,
            &decode_hex(PUBLIC_KEY.trim()).unwrap(),
        )
        .unwrap()
    }

    fn signed_change(change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut envelope: ChannelFeed = serde_json::from_slice(FIXTURE).unwrap();
        let mut payload: serde_json::Value = serde_json::from_str(&envelope.payload).unwrap();
        change(&mut payload);
        envelope.payload = serde_json::to_string(&payload).unwrap();
        envelope.signature = SigningKey::from_bytes(&[17; 32])
            .sign(envelope.payload.as_bytes())
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        serde_json::to_vec(&envelope).unwrap()
    }

    #[test]
    fn actual_signed_fixture_selects_exact_newer_update_but_never_sd_media() {
        let feed = fixture();
        assert_eq!(feed.sha256().len(), 64);
        assert_eq!(
            feed.select_update("am1-s9", "0.9.0", "board-default")
                .unwrap()
                .version,
            "0.10.0"
        );
        for (board, version, recipe) in [
            ("am1-s9i", "0.9.0", "board-default"),
            ("am1-s9", "0.8.0", "board-default"),
            ("am1-s9", "0.10.0", "board-default"),
            ("am1-s9", "1.0.0", "board-default"),
            ("am1-s9", "invalid", "board-default"),
            ("am1-s9", "0.9.0", "am2-s19j-xil-loki"),
            ("am2-s17e", "0.9.0", "board-default"),
        ] {
            assert!(feed.select_update(board, version, recipe).is_err());
        }
    }

    /// Replay-freshness refusals carry DISTINCT, operator-actionable messages
    /// (E5 design §2.2): a replayed older channel, an up-to-date board, and a
    /// too-old installed floor must never share one error string.
    #[test]
    fn replayed_older_equal_and_floor_selections_refuse_with_exact_messages() {
        let feed = fixture();
        // Fixture offers am1-s9 0.10.0 with minimum_version 0.9.0.
        // Older: a correctly signed feed replaying release 0.10.0 against an
        // installed 0.11.0 cannot downgrade — exact refusal message.
        assert_eq!(
            feed.select_update("am1-s9", "0.11.0", "board-default")
                .unwrap_err(),
            "This signed release is older than the installed version; a replayed channel cannot downgrade. Use first-install media to change versions deliberately."
        );
        // Equal: no-op, "already up to date" stays its own message.
        assert_eq!(
            feed.select_update("am1-s9", "0.10.0", "board-default")
                .unwrap_err(),
            "No newer release is available for this board."
        );
        // Floor: installed older than minimum_version refuses before any offer.
        assert_eq!(
            feed.select_update("am1-s9", "0.8.0", "board-default")
                .unwrap_err(),
            "The installed version is older than this release's minimum update version."
        );
        // Newer installed version eligible: the offer still selects.
        assert_eq!(
            feed.select_update("am1-s9", "0.9.0", "board-default")
                .unwrap()
                .version,
            "0.10.0"
        );
    }

    #[test]
    fn signature_channel_and_exact_payload_bytes_are_required() {
        let key = decode_hex(PUBLIC_KEY.trim()).unwrap();
        assert!(verify_with_key(FIXTURE, UpdateChannel::Stable, &key).is_err());
        assert!(verify_with_key(FIXTURE, UpdateChannel::Beta, &[5; 32]).is_err());
        let mut envelope: ChannelFeed = serde_json::from_slice(FIXTURE).unwrap();
        envelope.payload.push(' ');
        assert!(verify_with_key(
            &serde_json::to_vec(&envelope).unwrap(),
            UpdateChannel::Beta,
            &key
        )
        .is_err());
        assert!(verify_with_key(
            &vec![b' '; MAX_CHANNEL_FEED_BYTES + 1],
            UpdateChannel::Beta,
            &key
        )
        .is_err());
    }

    #[test]
    fn even_correctly_signed_invalid_metadata_is_refused() {
        let key = decode_hex(PUBLIC_KEY.trim()).unwrap();
        for (name, value) in [
            (
                "url",
                serde_json::json!("http://releases.example.invalid/a.tar"),
            ),
            (
                "url",
                serde_json::json!("https://user:password@example.invalid/a.tar"),
            ),
            (
                "url",
                serde_json::json!("https://example.invalid/a.tar#other"),
            ),
            ("sha256", serde_json::json!("A".repeat(64))),
            ("size", serde_json::json!(0)),
            ("version", serde_json::json!("newest")),
            ("minimum_version", serde_json::json!("1.0.0")),
            ("hardware_recipe", serde_json::json!("am2-s19j-xil-loki")),
        ] {
            let raw = signed_change(|payload| payload["targets"][0][name] = value);
            assert!(
                verify_with_key(&raw, UpdateChannel::Beta, &key).is_err(),
                "{name}"
            );
        }
        let duplicate = signed_change(|payload| {
            let target = payload["targets"][0].clone();
            payload["targets"].as_array_mut().unwrap().push(target);
        });
        assert!(verify_with_key(&duplicate, UpdateChannel::Beta, &key).is_err());
    }

    #[test]
    fn semantic_version_order_does_not_promote_prerelease_over_final() {
        assert!(version("0.10.0-beta.2").unwrap() < version("0.10.0").unwrap());
        assert!(version("v0.10.0").is_err());
        assert!(version("0.10.bad.0").is_err());
        let raw = signed_change(|payload| {
            payload["targets"][0]["version"] = serde_json::json!("0.10.0+build.2")
        });
        let feed = verify_with_key(
            &raw,
            UpdateChannel::Beta,
            &decode_hex(PUBLIC_KEY.trim()).unwrap(),
        )
        .unwrap();
        assert!(feed
            .select_update("am1-s9", "0.10.0+build.1", "board-default")
            .is_err());
    }

    #[test]
    fn rg_v_release_chain_selects_only_strictly_newer_versions() {
        let ordered = [
            "0.9.0-beta.1",
            "0.9.0-beta.2",
            "0.9.0-beta.10",
            "0.9.0",
            "0.10.0",
            "0.11.0-rc.1",
            "0.11.0",
        ];
        let key = decode_hex(PUBLIC_KEY.trim()).unwrap();
        for (idx, lower) in ordered.iter().enumerate() {
            for higher in &ordered[idx + 1..] {
                let raw = signed_change(|payload| {
                    payload["targets"][0]["version"] = serde_json::json!(higher);
                    payload["targets"][0]["minimum_version"] = serde_json::json!("0.9.0-beta.1");
                });
                let feed = verify_with_key(&raw, UpdateChannel::Beta, &key).unwrap();
                assert!(
                    feed.select_update("am1-s9", lower, "board-default").is_ok(),
                    "RG-V expected {lower} -> {higher} to be selected"
                );
                assert!(
                    feed.select_update("am1-s9", higher, "board-default")
                        .is_err(),
                    "RG-V expected equal {higher} -> {higher} to be refused"
                );
                let replay = signed_change(|payload| {
                    payload["targets"][0]["version"] = serde_json::json!(lower);
                    payload["targets"][0]["minimum_version"] = serde_json::json!("0.9.0-beta.1");
                });
                let replay_feed = verify_with_key(&replay, UpdateChannel::Beta, &key).unwrap();
                assert!(
                    replay_feed
                        .select_update("am1-s9", higher, "board-default")
                        .is_err(),
                    "RG-V expected replay {higher} -> {lower} to be refused"
                );
            }
        }
    }

    /// OTA-8: the optional publish timestamp is read tolerantly (absent on
    /// every existing feed), surfaced for forensic logging only, shape-checked
    /// as signed content, and NEVER a selection input — a stamp claiming any
    /// age leaves the monotone version floor exactly as decisive as before.
    #[test]
    fn published_at_is_read_tolerantly_and_never_trusted() {
        use ed25519_dalek::Signer;

        // The deployed fixture carries no published_at: absent must verify
        // and read back as None.
        let feed = fixture();
        assert_eq!(feed.published_at(), None);

        // A present, well-formed stamp must verify under the SAME law and be
        // exposed for logging — signed here with a fresh keypair (the fixture
        // private key is not shipped, by design).
        let signing = SigningKey::from_bytes(&[42; 32]);
        let public = decode_hex(&hex::encode(signing.verifying_key().as_bytes())).unwrap();        let stamp = |value: serde_json::Value| -> Vec<u8> {
            let mut envelope: ChannelFeed = serde_json::from_slice(FIXTURE).unwrap();
            let mut payload: serde_json::Value = serde_json::from_str(&envelope.payload).unwrap();
            payload["published_at"] = value;
            envelope.payload = serde_json::to_string(&payload).unwrap();
            envelope.signature = signing
                .sign(envelope.payload.as_bytes())
                .to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            serde_json::to_vec(&envelope).unwrap()
        };
        let stamped = match verify_with_key(
            &stamp(serde_json::json!("2026-11-05T12:00:00Z")),
            UpdateChannel::Beta,
            &public,
        ) {
            Ok(feed) => feed,
            Err(error) => panic!("a validly signed feed with a well-formed stamp must verify: {error}"),
        };
        assert_eq!(stamped.published_at(), Some("2026-11-05T12:00:00Z"));
        // Never a trust input: selection decisions are unchanged by it.
        assert!(stamped
            .select_update("am1-s9", "0.10.0", "board-default")
            .is_err());

        // Signed-content shape law: an oversized stamp is a producer defect
        // and refuses (bounded printable text, exactly like every other
        // signed field's hygiene). (VerifiedChannelFeed is deliberately not
        // Debug — it is an unforgeable authority type — so these branches
        // match instead of unwrapping.)
        let refusal = |raw: Vec<u8>| -> String {
            match verify_with_key(&raw, UpdateChannel::Beta, &public) {
                Err(error) => error,
                Ok(_) => panic!("a malformed published_at must refuse the feed"),
            }
        };
        let oversized = "x".repeat(65);
        assert!(refusal(stamp(serde_json::json!(oversized))).contains("published_at"));
        assert!(refusal(stamp(serde_json::json!(""))).contains("published_at"));
    }
}
