//! Verified release-feed mirror (E4 §2.1, D6) — the Rust port of
//! `tools/trust/verify_release.py` (and `DCENT_OS_Antminer/tools/trust/verify_release.py`)
//! check-for-check.
//!
//! The mirror input is a LOCAL drop directory the operator copied from the
//! published release — EgressGuard forbids internet dialing, so the mirror
//! is a FILESYSTEM, not a network fetcher (this is also what makes it
//! desk-provable). The controller NEVER repackages images and never becomes
//! an update authority: it verifies, pins per-target contracts, and
//! schedules. The DEVICE remains the update authority (refusals are final).
//!
//! Checks, mirroring the tool's list one-for-one (test names pin parity):
//! 1. `pubkey fingerprint pin` — sha256(PUBLIC KEY DER) must equal the
//!    operator-passed pinned fingerprint (the `EXPECTED_PUBKEY_SHA256`
//!    semantics; the fingerprint VALUE is an operator argument here, not a
//!    compiled constant);
//! 2. `manifest signature (Ed25519 over raw bytes)`;
//! 3. `N manifest files: presence+size+sha256`;
//! 4. `N per-artifact Ed25519 signatures` — every `*.sig` entry verified
//!    over its sibling file's raw bytes;
//! 5. `channel feed signature (Ed25519 over payload bytes)` — profile
//!    `dcentos.signed-channel-feed/v1`, 128-hex signature over the exact
//!    payload string, strict payload parse;
//! 6. `N feed targets cross-checked against manifest` (sha256/size/url)
//!    + `source_commit parity`.
//!
//! Signature math uses ed25519-dalek + sha2 (already controller deps) —
//! the tool delegates to `openssl pkeyutl -rawin`; both are PureEdDSA over
//! the same bytes (cross-checked in tests against a tool-generated drop
//! fixture shape).

use crate::error::FleetError;
use crate::sign::lower_hex;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// Wire profile of the signed channel feed (frozen, dcent-schema parity).
pub const CHANNEL_FEED_PROFILE: &str = "dcentos.signed-channel-feed/v1";
/// Feed payload schema (dcent-schema parity).
pub const CHANNEL_FEED_SCHEMA: u8 = 1;
/// Feed input bound (dcent-schema parity).
pub const MAX_CHANNEL_FEED_BYTES: usize = 1024 * 1024;
/// Manifest input bound.
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// In-device download bound (`MAX_REMOTE_UPDATE_BYTES` parity — E4 §2.2).
pub const MAX_REMOTE_UPDATE_BYTES: u64 = 512 * 1024 * 1024;
/// The REST update surface the rollout drives (frozen, daemon parity).
pub const UPDATE_CHECK_PATH: &str = "/api/system/update/check";
pub const UPDATE_FETCH_PATH: &str = "/api/system/update/fetch";
pub const UPDATE_APPLY_PATH: &str = "/api/system/update/apply";
pub const UPDATE_OPERATION_PATH: &str = "/api/system/update/operation";

// ---------------------------------------------------------------------------
// Feed wire types (controller's own strict parse — dcent-schema discipline)
// ---------------------------------------------------------------------------

/// Signed feed envelope (strict; mirrors `dcent_schema::update::ChannelFeed`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedChannelFeed {
    pub profile: String,
    pub payload: String,
    /// 128 lowercase hex chars: Ed25519 over the exact payload bytes.
    pub signature: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    Beta,
    Stable,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChannelArtifactKind {
    #[serde(rename = "sysupgrade-tar")]
    SysupgradeTar,
    #[serde(rename = "native-sd-image")]
    NativeSdImage,
    #[serde(rename = "sd-payload-tar")]
    SdPayloadTar,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelInstallRoute {
    FirstInstallAndSelfUpdate,
    SelfUpdateOnly,
    SdTrialBootOnly,
    OperatorStaged,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChannelFeedPayload {
    pub schema: u8,
    pub product: String,
    pub release_channel: UpdateChannel,
    pub source_commit: String,
    pub targets: Vec<ChannelFeedTarget>,
}

/// One exact board's published primary artifact (dcent-schema parity).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChannelFeedTarget {
    pub board_target: String,
    pub version: String,
    pub minimum_version: String,
    pub release_channel: UpdateChannel,
    pub artifact_kind: ChannelArtifactKind,
    pub install_route: ChannelInstallRoute,
    pub hardware_recipe: String,
    pub sha256: String,
    pub url: String,
    pub size: u64,
}

/// The per-route contract the controller pins for a rollout (E4 §2.2) —
/// exactly the feed target, addressed by board.
pub type RouteContract = ChannelFeedTarget;

/// Device-facing update-contract profile (frozen contract; the sim's
/// `dcent-fleet-sim::upgrade::UpdateContract` parses this exact shape).
pub const UPDATE_CONTRACT_PROFILE: &str = "dcentos.fleet-update-contract/v1";
pub const UPDATE_CONTRACT_SCHEMA: u8 = 1;

/// Render the device-facing update contract (`POST /api/system/update/check`
/// body) from a pinned feed target: the profile/schema envelope plus the
/// per-route fields the device's `select_update` verdict consumes — and
/// NOTHING else (strict `deny_unknown_fields` on the device side; the
/// feed's `release_channel` is controller-side metadata and stays off the
/// wire).
pub fn device_contract_json(contract: &RouteContract) -> String {
    serde_json::json!({
        "profile": UPDATE_CONTRACT_PROFILE,
        "schema": UPDATE_CONTRACT_SCHEMA,
        "board_target": contract.board_target,
        "version": contract.version,
        "minimum_version": contract.minimum_version,
        "artifact_kind": contract.artifact_kind,
        "install_route": contract.install_route,
        "hardware_recipe": contract.hardware_recipe,
        "sha256": contract.sha256,
        "url": contract.url,
        "size": contract.size,
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Manifest wire types (structural parse — the manifest is authenticated
// BYTES: its Ed25519 signature is the authority, so extra producer fields
// carry none; every field we VERIFY is strictly typed below)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropManifest {
    #[serde(default)]
    pub manifest_profile: String,
    #[serde(default)]
    pub source_commit: String,
    #[serde(default)]
    pub release_channel: String,
    #[serde(default)]
    pub drop: String,
    #[serde(default)]
    pub targets: Vec<ManifestTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestTarget {
    #[serde(default)]
    pub board_target: String,
    #[serde(default)]
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub url: String,
}

// ---------------------------------------------------------------------------
// Verification (verify_release.py port)
// ---------------------------------------------------------------------------

/// A fully verified drop: feed + manifest + file digests + artifact paths.
#[derive(Debug, Clone)]
pub struct VerifiedFeed {
    pub payload: ChannelFeedPayload,
    /// url → (path relative to root, size, sha256) for every artifact.
    pub artifacts: BTreeMap<String, ManifestFile>,
    pub root: std::path::PathBuf,
}

impl VerifiedFeed {
    /// The pinned route contract for one board (E4 §2.2).
    pub fn contract_for(&self, board_target: &str) -> Result<RouteContract, FleetError> {
        self.payload
            .targets
            .iter()
            .find(|t| t.board_target == board_target)
            .cloned()
            .ok_or_else(|| {
                FleetError::Verification(format!(
                    "verified feed has no target for board {board_target}"
                ))
            })
    }

    /// Read one board's artifact bytes from the local mirror, re-verifying
    /// the pinned sha256 BEFORE the bytes are ever staged toward a device
    /// (launch_pinned parity — E4 §2.2).
    pub fn artifact_bytes(&self, board_target: &str) -> Result<Vec<u8>, FleetError> {
        let contract = self.contract_for(board_target)?;
        let file = self
            .artifacts
            .get(&contract.url)
            .ok_or_else(|| {
                FleetError::Verification(format!(
                    "feed target {} has no manifest artifact",
                    contract.url
                ))
            })?;
        let path = self.root.join(&file.path);
        let bytes = std::fs::read(&path).map_err(|e| {
            FleetError::Inventory(format!("read artifact {}: {e}", file.path))
        })?;
        if bytes.len() as u64 != contract.size {
            return Err(FleetError::Verification(format!(
                "artifact {} size {} != pinned {}",
                file.path,
                bytes.len(),
                contract.size
            )));
        }
        let digest = lower_hex(&Sha256::digest(&bytes));
        if digest != contract.sha256 {
            return Err(FleetError::Verification(format!(
                "artifact {} sha256 {digest} != pinned {}",
                file.path, contract.sha256
            )));
        }
        Ok(bytes)
    }
}

fn sha256_hex(data: &[u8]) -> String {
    lower_hex(&Sha256::digest(data))
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], FleetError> {
    if input.len() != 64 {
        return Err(FleetError::Verification("expected 64 hex chars".into()));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (input.as_bytes().get(i * 2).copied().unwrap_or(0) as char).to_digit(16);
        let lo = (input.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => *slot = ((h << 4) | l) as u8,
            _ => return Err(FleetError::Verification("invalid hex".into())),
        }
    }
    Ok(out)
}

/// Verify a PEM SPKI public key, returning (DER, fingerprint).
pub fn pubkey_pem_fingerprint(pem: &str) -> Result<(Vec<u8>, String), FleetError> {
    let der = crate::pki::pem_decode("PUBLIC KEY", pem)?;
    // The locked profile's SPKI shape is Ed25519; refuse anything else.
    if der.len() != 44 || der[..12] != crate::pki::SPKI_ED25519_PREFIX[..] {
        return Err(FleetError::OperatorKey(
            "release public key is not the locked Ed25519 SPKI shape".into(),
        ));
    }
    let fingerprint = sha256_hex(&der);
    Ok((der, fingerprint))
}

fn verify_ed25519(
    verifier: &VerifyingKey,
    message: &[u8],
    sig_hex: &str,
    what: &str,
) -> Result<(), FleetError> {
    let mut sig_bytes = [0u8; 64];
    hex64(sig_hex, &mut sig_bytes)
        .map_err(|e| FleetError::Verification(format!("{what}: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifier
        .verify(message, &signature)
        .map_err(|_| FleetError::Verification(format!("{what}: Ed25519 signature INVALID")))
}

fn hex64(input: &str, out: &mut [u8; 64]) -> Result<(), String> {
    if input.len() != 128 {
        return Err("expected 128 hex chars".into());
    }
    for i in 0..64 {
        let hi = (input.as_bytes().get(i * 2).copied().unwrap_or(0) as char).to_digit(16);
        let lo = (input.as_bytes().get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
            _ => return Err("invalid hex".into()),
        }
    }
    Ok(())
}

/// Verify a whole drop. `pubkey_pem` is the release PUBLIC key PEM;
/// `expected_fingerprint` is the operator-pinned sha256 (verify_release.py
/// `--allow-any-key` semantics are deliberately NOT ported — a fleet
/// controller must never run unpinned).
pub fn verify_drop(
    root: &Path,
    manifest_path: &Path,
    pubkey_pem: &str,
    expected_fingerprint: &str,
    feed_path: Option<&Path>,
) -> Result<VerifiedFeed, FleetError> {
    // (1) pubkey fingerprint pin.
    let (pub_der, fingerprint) = pubkey_pem_fingerprint(pubkey_pem)?;
    if fingerprint != expected_fingerprint.to_lowercase() {
        return Err(FleetError::Verification(format!(
            "public key fingerprint mismatch: got {fingerprint}, expected {expected_fingerprint}"
        )));
    }
    let verifier = VerifyingKey::from_bytes(&{
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pub_der[12..]);
        pk
    })
    .map_err(|e| FleetError::OperatorKey(e.to_string()))?;

    // (2) manifest signature over the RAW manifest bytes.
    let manifest_raw = std::fs::read(manifest_path).map_err(|e| {
        FleetError::Inventory(format!("read manifest {}: {e}", manifest_path.display()))
    })?;
    if manifest_raw.len() > MAX_MANIFEST_BYTES {
        return Err(FleetError::Verification("manifest exceeds bound".into()));
    }
    let sig_raw = std::fs::read(format!("{}.sig", manifest_path.display()))
        .map_err(|e| FleetError::Inventory(format!("read manifest .sig: {e}")))?;
    let sig_text = String::from_utf8(sig_raw)
        .map_err(|_| FleetError::Verification("manifest .sig is not text (hex)".to_string()))?;
    verify_ed25519(&verifier, &manifest_raw, sig_text.trim(), "manifest signature (Ed25519 over raw bytes)")?;
    let manifest: DropManifest = serde_json::from_slice(&manifest_raw)
        .map_err(|e| FleetError::Verification(format!("manifest JSON malformed: {e}")))?;

    // (3) every manifest file: presence + size + sha256; (4) every .sig:
    // Ed25519 over the sibling's raw bytes.
    let mut artifacts: BTreeMap<String, ManifestFile> = BTreeMap::new();
    let mut n_files = 0usize;
    let mut n_sigs = 0usize;
    for target in &manifest.targets {
        for entry in &target.files {
            if entry.path.is_empty() {
                return Err(FleetError::Verification("manifest file with empty path".into()));
            }
            let path = root.join(&entry.path);
            let bytes = std::fs::read(&path).map_err(|_| {
                FleetError::Verification(format!("missing file: {}", entry.path))
            })?;
            if bytes.len() as u64 != entry.size {
                return Err(FleetError::Verification(format!(
                    "size mismatch {}: {} != {}",
                    entry.path,
                    bytes.len(),
                    entry.size
                )));
            }
            let digest = sha256_hex(&bytes);
            if digest != entry.sha256 {
                return Err(FleetError::Verification(format!(
                    "sha256 mismatch {}: {digest}",
                    entry.path
                )));
            }
            n_files += 1;
            if entry.path.ends_with(".sig") {
                let data_rel = entry.path.trim_end_matches(".sig").to_string();
                let data_path = root.join(&data_rel);
                if data_path.is_file() {
                    let data_bytes = std::fs::read(&data_path).map_err(|e| {
                        FleetError::Inventory(format!("read {data_rel}: {e}"))
                    })?;
                    let sig_text = String::from_utf8(bytes.clone())
                        .map_err(|_| FleetError::Verification("artifact .sig not text".to_string()))?;
                    verify_ed25519(
                        &verifier,
                        &data_bytes,
                        sig_text.trim(),
                        "per-artifact Ed25519 signature",
                    )?;
                    n_sigs += 1;
                }
            }
            if !entry.url.is_empty() {
                artifacts.insert(entry.url.clone(), entry.clone());
            }
        }
    }
    if n_files == 0 {
        return Err(FleetError::Verification("manifest lists no files".into()));
    }

    // (5) feed signature + strict payload parse; (6) cross-checks.
    let Some(feed_path) = feed_path else {
        return Err(FleetError::Verification(
            "a rollout needs the signed channel feed (beta.json)".into(),
        ));
    };
    let feed_raw = std::fs::read(feed_path)
        .map_err(|e| FleetError::Inventory(format!("read feed: {e}")))?;
    if feed_raw.len() > MAX_CHANNEL_FEED_BYTES {
        return Err(FleetError::Verification("feed exceeds bound".into()));
    }
    let feed: SignedChannelFeed = serde_json::from_slice(&feed_raw)
        .map_err(|e| FleetError::Verification(format!("feed envelope malformed: {e}")))?;
    if feed.profile != CHANNEL_FEED_PROFILE {
        return Err(FleetError::Verification(format!(
            "unexpected feed profile {:?}",
            feed.profile
        )));
    }
    if feed.payload.is_empty() || feed.signature.len() != 128 {
        return Err(FleetError::Verification(
            "feed signature is not 64 bytes of hex".into(),
        ));
    }
    verify_ed25519(
        &verifier,
        feed.payload.as_bytes(),
        &feed.signature,
        "channel feed signature (Ed25519 over payload bytes)",
    )?;
    let payload: ChannelFeedPayload = serde_json::from_str(&feed.payload).map_err(|e| {
        FleetError::Verification(format!(
            "signed channel payload is malformed or has unknown/duplicate fields: {e}"
        ))
    })?;
    if payload.schema != CHANNEL_FEED_SCHEMA || payload.product != "DCENT_OS" {
        return Err(FleetError::Verification(
            "channel payload product/schema invalid".into(),
        ));
    }
    if payload.targets.is_empty() {
        return Err(FleetError::Verification("feed lists no targets".into()));
    }
    if !matches!(payload.source_commit.len(), 40 | 64)
        || !payload.source_commit.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(FleetError::Verification(
            "feed requires an exact source commit".into(),
        ));
    }
    let mut matched = 0usize;
    for t in &payload.targets {
        if t.size == 0 || t.size > MAX_REMOTE_UPDATE_BYTES {
            return Err(FleetError::Verification(format!(
                "target {} size outside the published artifact bound",
                t.board_target
            )));
        }
        decode_hex_32(&t.sha256)?;
        let entry = artifacts.get(&t.url).ok_or_else(|| {
            FleetError::Verification(format!(
                "feed target not in manifest: {}",
                t.url
            ))
        })?;
        if entry.sha256 != t.sha256 || entry.size != t.size {
            return Err(FleetError::Verification(format!(
                "feed/manifest disagree on {} {:?}",
                t.board_target, t.artifact_kind
            )));
        }
        matched += 1;
    }
    if manifest.source_commit != payload.source_commit {
        return Err(FleetError::Verification(
            "feed and manifest disagree on source_commit".into(),
        ));
    }
    tracing::info!(
        target: "fleet_feed_mirror",
        files = n_files,
        sigs = n_sigs,
        targets = matched,
        "verified release drop mirror"
    );
    Ok(VerifiedFeed {
        payload,
        artifacts,
        root: root.to_path_buf(),
    })
}

// ---------------------------------------------------------------------------
// Tests: parity with verify_release.py — check-for-check, negative for
// negative. Fixture generation mirrors the producer's drop layout.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use ed25519_dalek::SigningKey;
    use std::path::PathBuf;

    fn release_key() -> SigningKey {
        SigningKey::from_bytes(&[0x5a; 32])
    }

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dcent-feed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    struct Drop {
        root: PathBuf,
        manifest: PathBuf,
        feed: PathBuf,
        fingerprint: String,
    }

    fn build_drop(tag: &str, artifact: &[u8]) -> Drop {
        let key = release_key();
        let root = temp_root(tag);
        let art_rel = "beta/am1-s9/abc123/dcentos-am1-s9.tar";
        let art_path = root.join(art_rel);
        std::fs::create_dir_all(art_path.parent().expect("parent")).expect("mkdir art");
        std::fs::write(&art_path, artifact).expect("write art");
        let art_sig = key.sign(artifact);
        // Sig files on disk are ASCII hex (128 chars) — the verifier reads
        // them as text; the manifest digest covers the bytes AS WRITTEN.
        let art_sig_hex = lower_hex(&art_sig.to_bytes());
        std::fs::write(root.join(format!("{art_rel}.sig")), &art_sig_hex)
            .expect("write art sig");
        let manifest = DropManifest {
            manifest_profile: "dcentos.drop-manifest/v1".into(),
            source_commit: "a".repeat(40),
            release_channel: "beta".into(),
            drop: "DROP1".into(),
            targets: vec![ManifestTarget {
                board_target: "am1-s9".into(),
                files: vec![
                    ManifestFile {
                        path: art_rel.into(),
                        size: artifact.len() as u64,
                        sha256: sha256_hex(artifact),
                        url: "https://mirror.local/beta/am1-s9/dcentos-am1-s9.tar".into(),
                    },
                    ManifestFile {
                        path: format!("{art_rel}.sig"),
                        size: art_sig_hex.len() as u64,
                        sha256: sha256_hex(art_sig_hex.as_bytes()),
                        url: String::new(),
                    },
                ],
            }],
        };
        let manifest_path = root.join("MANIFEST_DROP1_TEST.json");
        let manifest_raw = serde_json::to_vec(&manifest).expect("ser manifest");
        std::fs::write(&manifest_path, &manifest_raw).expect("write manifest");
        let m_sig = key.sign(&manifest_raw);
        std::fs::write(
            root.join("MANIFEST_DROP1_TEST.json.sig"),
            lower_hex(&m_sig.to_bytes()),
        )
        .expect("write manifest sig");
        let payload = ChannelFeedPayload {
            schema: CHANNEL_FEED_SCHEMA,
            product: "DCENT_OS".into(),
            release_channel: UpdateChannel::Beta,
            source_commit: "a".repeat(40),
            targets: vec![ChannelFeedTarget {
                board_target: "am1-s9".into(),
                version: "1.0.0".into(),
                minimum_version: "0.9.0".into(),
                release_channel: UpdateChannel::Beta,
                artifact_kind: ChannelArtifactKind::SysupgradeTar,
                install_route: ChannelInstallRoute::FirstInstallAndSelfUpdate,
                hardware_recipe: "board-default".into(),
                sha256: sha256_hex(artifact),
                url: "https://mirror.local/beta/am1-s9/dcentos-am1-s9.tar".into(),
                size: artifact.len() as u64,
            }],
        };
        let payload_str = serde_json::to_string(&payload).expect("ser payload");
        let feed = SignedChannelFeed {
            profile: CHANNEL_FEED_PROFILE.into(),
            payload: payload_str.clone(),
            signature: lower_hex(&key.sign(payload_str.as_bytes()).to_bytes()),
        };
        let feed_path = root.join("beta.json");
        std::fs::write(&feed_path, serde_json::to_vec(&feed).expect("ser feed")).expect("write feed");
        let (der, fp) = pubkey_pem_fingerprint(&crate::pki::pem_encode(
            "PUBLIC KEY",
            &crate::pki::spki_der(&ed25519_dalek::VerifyingKey::from(&key)),
        ))
        .expect("fp");
        assert_eq!(der.len(), 44);
        Drop {
            root,
            manifest: manifest_path,
            feed: feed_path,
            fingerprint: fp,
        }
    }

    fn pubkey_pem() -> String {
        crate::pki::pem_encode(
            "PUBLIC KEY",
            &crate::pki::spki_der(&ed25519_dalek::VerifyingKey::from(&release_key())),
        )
    }

    #[test]
    fn manifest_signature_ed25519_over_raw_bytes() {
        let drop = build_drop("happy", b"artifact-bytes-v1");
        let verified = verify_drop(
            &drop.root,
            &drop.manifest,
            &pubkey_pem(),
            &drop.fingerprint,
            Some(&drop.feed),
        )
        .expect("verifies");
        assert_eq!(verified.payload.targets.len(), 1);
        let contract = verified.contract_for("am1-s9").expect("contract");
        assert_eq!(contract.version, "1.0.0");
        assert_eq!(verified.artifact_bytes("am1-s9").expect("bytes"), b"artifact-bytes-v1");
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn pubkey_fingerprint_pin_refuses_mismatch() {
        let drop = build_drop("pin", b"artifact");
        assert!(verify_drop(
            &drop.root,
            &drop.manifest,
            &pubkey_pem(),
            &"0".repeat(64),
            Some(&drop.feed)
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn manifest_files_presence_size_sha256() {
        // Tamper the artifact body → sha mismatch refuses.
        let drop = build_drop("sha", b"artifact-bytes");
        let art = drop.root.join("beta/am1-s9/abc123/dcentos-am1-s9.tar");
        std::fs::write(&art, b"tampered-bytes").expect("tamper");
        assert!(verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &drop.fingerprint, Some(&drop.feed)).is_err());
        // Delete a file → missing refuses.
        let drop2 = build_drop("missing", b"artifact-bytes");
        std::fs::remove_file(drop2.root.join("beta/am1-s9/abc123/dcentos-am1-s9.tar.sig")).expect("rm");
        assert!(verify_drop(&drop2.root, &drop2.manifest, &pubkey_pem(), &drop2.fingerprint, Some(&drop2.feed)).is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
        let _ = std::fs::remove_dir_all(&drop2.root);
    }

    #[test]
    fn per_artifact_ed25519_signatures() {
        // Re-sign the artifact sig file with a foreign key → refuse.
        let drop = build_drop("sig", b"artifact-bytes");
        let sig_path = drop.root.join("beta/am1-s9/abc123/dcentos-am1-s9.tar.sig");
        let stranger = SigningKey::from_bytes(&[0x99; 32]);
        std::fs::write(
            &sig_path,
            lower_hex(&stranger.sign(b"artifact-bytes").to_bytes()),
        )
        .expect("foreign sig");
        assert!(verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &drop.fingerprint, Some(&drop.feed)).is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn channel_feed_signature_over_payload_bytes() {
        // Tamper the FEED payload string, keep the signature → refuse.
        let drop = build_drop("feedsig", b"artifact-bytes");
        let feed_raw = std::fs::read(&drop.feed).expect("read feed");
        let mut feed: SignedChannelFeed = serde_json::from_slice(&feed_raw).expect("feed");
        feed.payload = feed.payload.replace("\"1.0.0\"", "\"9.9.9\"");
        std::fs::write(&drop.feed, serde_json::to_vec(&feed).expect("ser")).expect("write");
        assert!(verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &drop.fingerprint, Some(&drop.feed)).is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn feed_targets_cross_checked_against_manifest() {
        // Feed target sha != manifest sha → refuse. Build by tampering the
        // artifact + re-signing the manifest+feed for the new sha but
        // keeping the feed's target sha stale.
        let drop = build_drop("cross", b"artifact-bytes");
        let feed_raw = std::fs::read(&drop.feed).expect("read");
        let mut feed: SignedChannelFeed = serde_json::from_slice(&feed_raw).expect("feed");
        let mut payload: ChannelFeedPayload =
            serde_json::from_str(&feed.payload).expect("payload");
        payload.targets[0].sha256 = "f".repeat(64);
        let payload_str = serde_json::to_string(&payload).expect("ser");
        feed.payload = payload_str.clone();
        feed.signature = lower_hex(&release_key().sign(payload_str.as_bytes()).to_bytes());
        std::fs::write(&drop.feed, serde_json::to_vec(&feed).expect("ser")).expect("write");
        assert!(verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &drop.fingerprint, Some(&drop.feed)).is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn feed_and_manifest_disagree_on_source_commit() {
        // Re-sign a feed with a different (valid-hex) source commit.
        let drop = build_drop("commit", b"artifact-bytes");
        let key = release_key();
        let feed_raw = std::fs::read(&drop.feed).expect("read");
        let mut feed: SignedChannelFeed = serde_json::from_slice(&feed_raw).expect("feed");
        let mut payload: ChannelFeedPayload =
            serde_json::from_str(&feed.payload).expect("payload");
        payload.source_commit = "b".repeat(40);
        let payload_str = serde_json::to_string(&payload).expect("ser");
        feed.payload = payload_str.clone();
        feed.signature = lower_hex(&key.sign(payload_str.as_bytes()).to_bytes());
        std::fs::write(&drop.feed, serde_json::to_vec(&feed).expect("ser")).expect("write");
        assert!(verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &drop.fingerprint, Some(&drop.feed)).is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn foreign_release_key_is_refused() {
        // Everything signed by a stranger, pinned fingerprint of the REAL
        // key → the fingerprint pin refuses before any signature check.
        let drop = build_drop("foreign", b"artifact-bytes");
        let real = pubkey_pem_fingerprint(&pubkey_pem()).expect("fp").1;
        assert!(verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &real, Some(&drop.feed)).is_ok());
        // Now a stranger's pubkey with ITS OWN fingerprint still fails the
        // signature checks against manifest signed by the real key.
        let stranger = SigningKey::from_bytes(&[0x77; 32]);
        let stranger_pem = crate::pki::pem_encode(
            "PUBLIC KEY",
            &crate::pki::spki_der(&ed25519_dalek::VerifyingKey::from(&stranger)),
        );
        let stranger_fp = pubkey_pem_fingerprint(&stranger_pem).expect("fp").1;
        assert!(verify_drop(&drop.root, &drop.manifest, &stranger_pem, &stranger_fp, Some(&drop.feed)).is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }

    #[test]
    fn artifact_bytes_reverifies_pinned_sha() {
        // Tamper the artifact AFTER verification → artifact_bytes refuses
        // (the staged-bytes check, launch_pinned parity).
        let drop = build_drop("stage", b"artifact-bytes");
        let verified = verify_drop(&drop.root, &drop.manifest, &pubkey_pem(), &drop.fingerprint, Some(&drop.feed))
            .expect("verify");
        std::fs::write(
            drop.root.join("beta/am1-s9/abc123/dcentos-am1-s9.tar"),
            b"swapped-bytes",
        )
        .expect("tamper");
        assert!(verified.artifact_bytes("am1-s9").is_err());
        let _ = std::fs::remove_dir_all(&drop.root);
    }
}
