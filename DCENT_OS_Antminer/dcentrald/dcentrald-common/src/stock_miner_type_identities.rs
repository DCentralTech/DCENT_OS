//! Stock BMU miner-type identity strings — registry-side detection seeds.
//!
//! Every Bitmain stock `.bmu` image header carries a `miner_type_hash`
//! (u64 LE @2). Lane E15 (2026-10-11) resolved the frontier preimages and
//! verified the naming law over 30+ held stock images (2021→2026, zynq/CV/
//! AML carriers):
//!
//! ```text
//! header.miner_type_hash == CityHash64(identity string)
//! ```
//!
//! where the identity string is **the device's `/etc/subtype` value** for a
//! stock single image and **the exact partition name (`<carrier>_<machine-
//! family>`)** for a merge inner image. Canonical evidence:
//!
//! (§2 the four frontier resolutions, §3 the naming law + subtype sweep,
//! §4 the stock S21-generation AML identity table).
//!
//! What this table is: **detection seeds keyed to registry rows** — the
//! identity string a stock unit of a registered product reports (or that an
//! image header gates on), so detection/restoration flows can name the
//! family before a first capture. What it is NOT:
//!
//! * it is NOT the hash derivation — the CityHash64 implementation and the
//!   identity-string law live toolbox-side (`dcent_toolbox.bmu`; sibling
//!   toolbox-oracle lane). This module records resolved facts only.
//! * it is NOT runtime authority — an identity string never admits a board,
//!   flips a facet, or upgrades a tier. Rows stay capture-first until live
//!   evidence.
//! * entries with `board_target: ""` are products the registry deliberately
//!   does NOT carry yet, recording the resolved identity so the lane that
//!   eventually registers the row has the seed ready; tests pin that they
//!   stay unregistered. (Historical example: U3S19XP+H sat here with
//!   `board_target: ""` after the am-hydro-rows lane rejected the row as
//!   carrier-inference-only; the frontier §9 decode made the carrier
//!   first-party and the bm1370-ladder lane registered
//!   `cv1835-u3s19xpplush`, wiring the seed — 2026-10-12. No `""` entries
//!   remain today.)
//!
//! Restoration-relevant enforcement split (same doc §5, proven by executing
//! the device's own parsers under `qemu-arm`): the **update-environment**
//! FileParser ignores the minerType argument (flashes by signature only),
//! while the **running-system (minerfs)** FileParser enforces the binding
//! (`rc=30` on mismatch). Stock firmware for one model will *parse* on
//! another of the same carrier identity family — whether it *runs* is a
//! topology question, never a hash question.

/// One resolved stock identity string, keyed to a registry row (or to `""`
/// for a deliberately-unregistered product).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StockMinerTypeIdentity {
    /// Registered `board_target`, or `""` when the product has no row yet.
    pub board_target: &'static str,
    /// The exact identity string (byte-exact; case matters).
    pub identity: &'static str,
    /// `header.miner_type_hash` where the evidence doc quotes it numerically
    /// (u64 as printed in the doc, e.g. `0x7AC599F8D7CEF945`).
    pub header_hash_le: Option<u64>,
    /// Evidence section of the E15 preimage doc.
    pub evidence: &'static str,
    pub notes: &'static str,
}

/// The registry-side seed table. Every entry cites the E15 preimage doc.
pub const STOCK_MINER_TYPE_IDENTITIES: &[StockMinerTypeIdentity] = &[
    // ---- §2: the four frontier resolutions --------------------------------
    StockMinerTypeIdentity {
        board_target: "am2-u3s21exph",
        identity: "zynq7007_HHB70XXX",
        header_hash_le: Some(0x7AC5_99F8_D7CE_F945),
        evidence: "e15-miner-type-hash-preimages §2 (U3S21EXPH FR-1.76)",
        notes: "proven by executing the device's own minerfs FileParser under qemu-arm: \
                accepts `-f zynq7007_HHB70XXX` rc=0, rejects S19/S21 rc=30. The U3S21EXPH \
                image and the S21 XP Hyd stock image SHARE this identity (§3) — the \
                container product is firmware-compatible with the S21 XP Hyd family at \
                the subtype gate.",
    },
    StockMinerTypeIdentity {
        // cv1835-u3s19xpplush (registered 2026-10-12, bm1370-ladder lane):
        // the frontier §9 decode made the carrier first-party (CV1835
        // DTB/modules/eMMC map decoded from the held FR-1.4 .bmu), which
        // superseded the am-hydro-rows rejection ("carrier inference-only").
        board_target: "cv1835-u3s19xpplush",
        identity: "CVCtrl_HHB68XXX",
        header_hash_le: Some(0x5F09_7591_F7C4_13E4),
        evidence: "e15-miner-type-hash-preimages §2 (U3S19XP+H FR-1.4)",
        notes: "proven by executing the device's own cpio FileParser under qemu-arm with \
                its own sysroot (accepts `-f CVCtrl_HHB68XXX`, 'All Done!', rc=0). The row \
                is capture-first evidence-only: the identity keys detection, never a \
                facet; the container's hashboards stay RUNTIME-DISCOVERED (the update \
                env's HHB68xxx BM1368 topol template is shared, not target evidence — \
                frontier §9.2).",
    },
    StockMinerTypeIdentity {
        board_target: "amlogic-s21plusplus",
        identity: "AMLCtrl_A3HB707XX",
        header_hash_le: Some(0x09D0_1FBD_A379_D0B2),
        evidence: "e15-miner-type-hash-preimages §2 (S21++ FR-1.6)",
        notes: "exact CityHash64 match over the structured carrier-family space; the aml \
                body remains encrypted. Places S21++ on an AIR-COOLED 707-family board — \
                the frontier doc's UNVERIFIED 'hydro sibling' reading is superseded \
                (MEDIUM confidence, single-source, per the doc's own §7).",
    },
    StockMinerTypeIdentity {
        board_target: "amlogic-s21proplus",
        identity: "AMLCtrl_A3HB7060X",
        header_hash_le: Some(0x55F1_D49C_EF9C_579D),
        evidence: "e15-miner-type-hash-preimages §2 (S21 Pro+ FR-1.88)",
        notes: "same method; lands on the S21 Pro board family (A3HB706xx) — independent \
                corroboration of the byte-size-twin analysis (frontier §3.1/§9.6).",
    },
    // ---- §4: the stock S21-generation AML identities ----------------------
    StockMinerTypeIdentity {
        board_target: "am3-s21",
        identity: "AMLCtrl_BHB68XXX",
        header_hash_le: Some(0xDF50_CF3A_2902_E0E8),
        evidence: "e15-miner-type-hash-preimages §4 (Antminer-S21-AML-release-202410111634)",
        notes: "line up with the registry hashboard roster BHB68603/606 (gpio437 contract).",
    },
    StockMinerTypeIdentity {
        board_target: "am3-s21pro",
        identity: "AMLCtrl_A3HB70XXX",
        header_hash_le: Some(0xD815_4E42_2CF6_2711),
        evidence: "e15-miner-type-hash-preimages §4 (Antminer-S21-Pro-AML-release-202408281552)",
        notes: "S21 Pro roster A3HB70601/02.",
    },
    StockMinerTypeIdentity {
        board_target: "am3-s21xp",
        identity: "AMLCtrl_A3HB705XX",
        header_hash_le: Some(0x7EB9_15D3_617C_9CA0),
        evidence: "e15-miner-type-hash-preimages §4 (Antminer-S21-XP-AML-release-202411051642)",
        notes: "S21 XP roster A3HB70501/02/03. The S21Imm-AML identity (same §4) remains \
                UNRESOLVED after 16.5M structured candidates — recorded here as the open \
                item, not an entry.",
    },
    // ---- §3: subtype-sweep-verified stock singles keyed to registry rows --
    StockMinerTypeIdentity {
        board_target: "am2-s21-hydro",
        identity: "zynq7007_HHB68XXX",
        header_hash_le: None,
        evidence: "e15-miner-type-hash-preimages §3 (S21 Hyd 2024-05 subtype sweep)",
        notes: "factory wildcard-family subtype; numeric header hash not doc-quoted.",
    },
    StockMinerTypeIdentity {
        board_target: "am2-s21xp-hydro",
        identity: "zynq7007_HHB70XXX",
        header_hash_le: Some(0x7AC5_99F8_D7CE_F945),
        evidence: "e15-miner-type-hash-preimages §3 (S21 XP Hyd 2024-10)",
        notes: "byte-read header equals the U3S21EXPH hash — the shared-identity fact.",
    },
    StockMinerTypeIdentity {
        board_target: "am2-s19pro-hydro",
        identity: "zynq7007_HHB426X2",
        header_hash_le: None,
        evidence: "e15-miner-type-hash-preimages §3 (S19 Pro Hydro 2024-02)",
        notes: "subtype-family drift inside one product line (2022-06/2023-03 builds \
                carry zynq7007_HHB42XXX, 2024-02 carries HHB426X2) — restoration-relevant: \
                the minerfs FileParser gates on the exact subtype (doc §5).",
    },
    StockMinerTypeIdentity {
        board_target: "am2-s19pro-plus-hydro",
        identity: "zynq7007_HHB42XXX",
        header_hash_le: None,
        evidence: "e15-miner-type-hash-preimages §3 (S19 Pro+ Hydro 2023-03)",
        notes: "the earlier wildcard form of the same HHB426xx family.",
    },
    StockMinerTypeIdentity {
        board_target: "am2-s21plus-hydro",
        identity: "zynq7007_H6HB70701",
        header_hash_le: Some(0xFDFD_1E95_EC24_FD1A),
        evidence: "e15-miner-type-hash-preimages §3 / frontier §9.5 (S21+ Hyd zynq merge inner)",
        notes: "merge inner identity = partition name; re-confirms the frontier resolution.",
    },
    StockMinerTypeIdentity {
        board_target: "am2-s21plus-hydro",
        identity: "AMLCtrl_H6HB70701",
        header_hash_le: Some(0x572F_E2E7_5171_7BCC),
        evidence: "e15-miner-type-hash-preimages §3 / frontier §9.5 (S21+ Hyd aml merge inner)",
        notes: "the aml inner of the same merge image — the only AML-side identity for the \
                dual-carrier S21+ Hyd product class (the registered row is the xil side).",
    },
    StockMinerTypeIdentity {
        board_target: "am2-s19",
        identity: "zynq7007_NBS1902",
        header_hash_le: None,
        evidence: "e15-miner-type-hash-preimages §3 (S19 2021-11 subtype sweep)",
        notes: "subtype of the held stock single; NBP1901 (S19 Pro) and NBT1903 (T19) are \
                the sibling forms (S19 Pro row cites NBP1901 already via its driver lineage).",
    },
    StockMinerTypeIdentity {
        board_target: "am3-s19kpro",
        identity: "AMLCtrl_BHB56XXX",
        header_hash_le: Some(0xB090_9B8B_D8F3_6BFB),
        evidence: "e15-miner-type-hash-preimages §3 (S19k Pro AML merge inner)",
        notes: "S19 XP / S19j XP / S19k Pro SHARE one carrier identity per control board \
                (identical inner hashes across the three 2024 merges) — stock for one \
                model parses on another of the family; running is a topol question.",
    },
];

/// Look up all identity seeds for a registered board target.
pub fn identities_for(board_target: &str) -> Vec<&'static StockMinerTypeIdentity> {
    STOCK_MINER_TYPE_IDENTITIES
        .iter()
        .filter(|entry| entry.board_target == board_target)
        .collect()
}

/// Path of the canonical evidence doc (tracked in-repo; tests pin presence).
pub const EVIDENCE_DOC: &str =
    "";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_desc::BoardDesc;

    /// Every non-empty seed key resolves to a registered BoardDesc row —
    /// the table may never drift from the registry it seeds.
    #[test]
    fn every_seed_key_resolves_to_a_registered_row() {
        for entry in STOCK_MINER_TYPE_IDENTITIES {
            if entry.board_target.is_empty() {
                continue;
            }
            assert!(
                BoardDesc::lookup(entry.board_target).is_some(),
                "identity seed key {} is not a registered board_target",
                entry.board_target
            );
        }
    }

    /// U3S19XP+H: REGISTERED and wired (bm1370-ladder lane, 2026-10-12).
    /// The seed's `CVCtrl_HHB68XXX` identity (header hash
    /// `0x5F097591F7C413E4`) is keyed to the `cv1835-u3s19xpplush` row the
    /// same lane registered; the table carries no unregistered-product
    /// (`""`) entries today.
    #[test]
    fn u3s19xpplush_identity_is_registered_and_wired() {
        // No unregistered-product seeds remain.
        assert!(
            identities_for("").is_empty(),
            "unregistered-product seeds must be registered or explicitly re-adjudicated"
        );
        let seeds = identities_for("cv1835-u3s19xpplush");
        assert_eq!(seeds.len(), 1, "exactly one u3s19xpplush seed");
        assert_eq!(seeds[0].identity, "CVCtrl_HHB68XXX");
        assert_eq!(seeds[0].header_hash_le, Some(0x5F09_7591_F7C4_13E4));
        // The row exists and is the capture-first Cvitek container row.
        let row = BoardDesc::lookup("cv1835-u3s19xpplush")
            .expect("cv1835-u3s19xpplush registered (bm1370-ladder, 2026-10-12)");
        assert!(matches!(
            row.runtime_status,
            dcent_schema::hardware::RuntimeStatus::CaptureFirst { .. }
        ));
        assert!(!row.first_install_supported && row.mining_default_enabled);
    }

    /// The four frontier preimages are pinned to the doc's exact values
    /// (e15-miner-type-hash-preimages-re.md §2 table).
    #[test]
    fn frontier_preimages_match_the_evidence_doc() {
        let expected = [
            ("am2-u3s21exph", "zynq7007_HHB70XXX", 0x7AC5_99F8_D7CE_F945u64),
            ("amlogic-s21plusplus", "AMLCtrl_A3HB707XX", 0x09D0_1FBD_A379_D0B2),
            ("amlogic-s21proplus", "AMLCtrl_A3HB7060X", 0x55F1_D49C_EF9C_579D),
        ];
        for (target, identity, hash) in expected {
            let seeds = identities_for(target);
            assert!(
                seeds.iter().any(|s| s.identity == identity && s.header_hash_le == Some(hash)),
                "{target} must carry identity {identity} with doc hash {hash:#x}"
            );
        }
        // The S21-generation AML trio (doc §4).
        let expected = [
            ("am3-s21", "AMLCtrl_BHB68XXX", 0xDF50_CF3A_2902_E0E8u64),
            ("am3-s21pro", "AMLCtrl_A3HB70XXX", 0xD815_4E42_2CF6_2711),
            ("am3-s21xp", "AMLCtrl_A3HB705XX", 0x7EB9_15D3_617C_9CA0),
        ];
        for (target, identity, hash) in expected {
            let seeds = identities_for(target);
            assert!(
                seeds.iter().any(|s| s.identity == identity && s.header_hash_le == Some(hash)),
                "{target} must carry identity {identity} with doc hash {hash:#x}"
            );
        }
    }

    /// The shared-identity fact (doc §3 consequence): the U3S21EXPH container
    /// image and the S21 XP Hyd stock image gate on the SAME subtype.
    #[test]
    fn u3s21exph_and_s21xp_hydro_share_the_subtype_identity() {
        let shared = (
            identities_for("am2-u3s21exph").first().copied().expect("u3s21exph seed"),
            identities_for("am2-s21xp-hydro").first().copied().expect("s21xp-hydro seed"),
        );
        assert_eq!(shared.0.identity, shared.1.identity);
        assert_eq!(shared.0.header_hash_le, shared.1.header_hash_le);
        assert_eq!(shared.0.identity, "zynq7007_HHB70XXX");
    }

    /// No duplicate (target, identity) pairs; every identity is non-empty and
    /// every evidence line cites the doc.
    #[test]
    fn seed_table_is_well_formed() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in STOCK_MINER_TYPE_IDENTITIES {
            assert!(!entry.identity.is_empty());
            assert!(!entry.evidence.is_empty());
            assert!(entry.evidence.contains("e15-miner-type-hash-preimages"));
            assert!(entry.notes.len() > 16, "notes must be substantive");
            assert!(
                seen.insert((entry.board_target, entry.identity)),
                "duplicate seed ({}, {})",
                entry.board_target,
                entry.identity
            );
        }
        // Every identity follows the <carrier>_<family> grammar the doc §3
        // states (zynq7007_ / AMLCtrl_ / CVCtrl_ prefixes).
        for entry in STOCK_MINER_TYPE_IDENTITIES {
            assert!(
                entry.identity.starts_with("zynq7007_")
                    || entry.identity.starts_with("AMLCtrl_")
                    || entry.identity.starts_with("CVCtrl_"),
                "identity {} outside the carrier grammar",
                entry.identity
            );
        }
    }

    /// The cited evidence doc exists in the repo checkout (the corpus doc is
    /// tracked; a moved/renamed doc must update EVIDENCE_DOC).
    #[test]
    fn evidence_doc_exists_in_repo() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../")
            .join(EVIDENCE_DOC);
        assert!(path.is_file(), "missing evidence doc at {}", path.display());
    }
}
