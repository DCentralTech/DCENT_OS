// SPDX-License-Identifier: GPL-3.0-only
//! Exact installed CV package identity. A successful comparison grants no
//! hardware authority. Registry and observed identity come from separate
//! sources; neither may be populated from the package being checked.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TrialIdentity {
    pub(crate) board_target: String,
    pub(crate) controller: String,
    pub(crate) selector: String,
    pub(crate) starting_firmware: String,
    pub(crate) stock_inner_sha256: String,
    pub(crate) stock_parent_sha256: String,
}

pub(crate) struct RegistryRow {
    pub(crate) identity: TrialIdentity,
    pub(crate) channel: &'static str,
}

#[derive(Serialize)]
pub(crate) struct Member {
    bytes: u64,
    sha256: String,
}

pub(crate) fn measure(input: impl Read, limit: u64) -> Result<Member, String> {
    let mut hasher = Sha256::new();
    let bytes = std::io::copy(&mut input.take(limit + 1), &mut hasher)
        .map_err(|e| format!("CV member read failed: {e}"))?;
    if bytes == 0 || bytes > limit {
        return Err("CV member is outside its size bound".into());
    }
    Ok(Member {
        bytes,
        sha256: format!("{:x}", hasher.finalize()),
    })
}

#[derive(Serialize)]
pub(crate) struct Members {
    #[serde(rename = "etc/dcentrald.toml")]
    pub(crate) defaults: Member,
    #[serde(rename = "usr/libexec/dcent/cv1835-entry")]
    pub(crate) entry: Member,
    #[serde(rename = "usr/sbin/dcentrald")]
    pub(crate) daemon: Member,
}

#[derive(Serialize)]
struct Manifest<'a> {
    channel: &'a str,
    identity: &'a TrialIdentity,
    manifest_profile: &'static str,
    members: &'a Members,
    route: &'static str,
    version: &'a str,
}

fn expected_manifest(
    registry: Option<&RegistryRow>,
    observed: &TrialIdentity,
    members: &Members,
    version: &str,
) -> Result<Vec<u8>, String> {
    let row = registry.ok_or("no registered CV preview product")?;
    if row.identity != *observed {
        return Err(
            "CV registry and independent origin/controller/board observations differ".into(),
        );
    }
    if !matches!(row.channel, "lab-preview" | "experimental") || version != "0.11.0" {
        return Err("ineligible CV product channel or compiled version".into());
    }
    // All keys, including each nested member, follow the producer's ASCII
    // sort_keys=True order. Comparing exact bytes also refuses duplicate,
    // missing or unknown fields and alternative spellings/normalizations.
    let doc = Manifest {
        channel: row.channel,
        identity: observed,
        manifest_profile: "dcentos-cv-service/v1",
        members,
        route: "competitor_migration",
        version,
    };
    let mut expected = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
    expected.push(b'\n');
    Ok(expected)
}

fn verify_signature(key: &VerifyingKey, bytes: &[u8], signature: &[u8]) -> Result<(), String> {
    let signature = Signature::from_slice(signature).map_err(|_| "invalid CV signature length")?;
    key.verify_strict(bytes, &signature)
        .map_err(|_| "invalid CV manifest signature".into())
}

pub(crate) fn verify(
    registry: Option<&RegistryRow>,
    observed: &TrialIdentity,
    members: &Members,
    compiled_version: &str,
    compiled_current_key: &VerifyingKey,
    manifest: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if manifest.is_empty() || manifest.len() > 4096 {
        return Err("CV manifest is outside the size bound".into());
    }
    verify_signature(compiled_current_key, manifest, signature)?;
    let expected = expected_manifest(registry, observed, members, compiled_version)?;
    if manifest != expected.as_slice() {
        return Err(
            "signed CV manifest differs from the registered product or installed bytes".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retail() -> TrialIdentity {
        // December signed OEM parent and authenticated inner, cv1835_stock_boot_inputs.py.
        TrialIdentity {
            board_target: "cv1835-s19jpro-bhb42601".into(),
            controller: "CVCtrl_BHB42XXX".into(),
            selector: "BHB42601".into(),
            starting_firmware: "vnish-anthillos-1.2.6".into(),
            stock_inner_sha256: "5a8312ec4c55639e6c3a05ad5828079e3b54ee08c55798b12e03b5783bdf34d7"
                .into(),
            stock_parent_sha256: "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5"
                .into(),
        }
    }
    fn example_members() -> Members {
        Members {
            entry: measure(&b"entry"[..], 4096).unwrap(),
            defaults: measure(&b"defaults"[..], 4096).unwrap(),
            daemon: measure(&b"fixture-executable"[..], 256 * 1024 * 1024).unwrap(),
        }
    }

    #[test]
    fn exact_serialization_and_independent_identity() {
        let id = retail();
        let members = example_members();
        let mut row = RegistryRow {
            identity: id.clone(),
            channel: "lab-preview",
        };
        let expected = expected_manifest(Some(&row), &id, &members, "0.11.0").unwrap();
        assert_eq!(
            expected,
            include_bytes!("../tests/fixtures/cv1835-trial-manifest.json")
        );
        let mut crossed = id.clone();
        crossed.stock_parent_sha256 =
            "59d92bf5975e739da60338b2c31960fb7dba6c95cba560c6346a186b3dc4ec48".into();
        assert!(expected_manifest(Some(&row), &crossed, &members, "0.11.0").is_err());
        crossed = id.clone();
        crossed.selector = "BHB42603".into();
        assert!(expected_manifest(Some(&row), &crossed, &members, "0.11.0").is_err());
        crossed = id.clone();
        crossed.starting_firmware = "awesome-1.2.6".into();
        assert!(expected_manifest(Some(&row), &crossed, &members, "0.11.0").is_err());
        assert!(expected_manifest(None, &id, &members, "0.11.0").is_err());
        row.channel = "experimental";
        assert_ne!(
            expected_manifest(Some(&row), &id, &members, "0.11.0").unwrap(),
            expected
        );
        row.channel = "beta";
        assert!(expected_manifest(Some(&row), &id, &members, "0.11.0").is_err());
        row.channel = "lab-preview";
        assert!(expected_manifest(Some(&row), &id, &members, "0.10.0").is_err());
        let mut changed = example_members();
        changed.daemon = measure(&b"changed-executable"[..], 256 * 1024 * 1024).unwrap();
        assert_ne!(
            expected_manifest(Some(&row), &id, &changed, "0.11.0").unwrap(),
            expected
        );
        assert!(measure(&b"12345"[..], 4).is_err());
    }

    #[test]
    fn public_signature_vector_and_tamper_refusal() {
        // RFC 8032 section 7.1 TEST 1. Public key, message and signature only.
        let public =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let key = VerifyingKey::from_bytes(&public.try_into().unwrap()).unwrap();
        let sig = hex::decode(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))
        .unwrap();
        verify_signature(&key, b"", &sig).unwrap();
        assert!(verify_signature(&key, b"x", &sig).is_err());
        let id = retail();
        let members = example_members();
        let row = RegistryRow {
            identity: id.clone(),
            channel: "lab-preview",
        };
        let manifest = expected_manifest(Some(&row), &id, &members, "0.11.0").unwrap();
        assert!(verify(Some(&row), &id, &members, "0.11.0", &key, &manifest, &sig).is_err());
    }
}
