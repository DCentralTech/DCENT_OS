//! Presentation from an exact, consistent image declaration; never admission.

use crate::{
    DeclaredIdentitySource, HardwareIdentityClaim, HardwareIdentityEvidenceSource, HardwareInfo,
};
use dcentrald_common::board_desc::{AsicProtocolIdentity, BoardDesc};

/// A reviewed presentation catalog, deliberately separate from mining profiles.
/// The labels name existing exact target rows, not measured miner identity.
/// `am2-s17p` covers S17/S17 Pro and therefore retains the existing fallback;
/// the human SKU spelling of `am3-s19jproa` is not settled here either.
const DECLARED_MODELS: &[(&str, &str, &str)] = &[
    ("am1-s9", "BM1387", "Antminer S9"),
    ("am1-s9i", "BM1387", "Antminer S9i"),
    ("am1-s9j", "BM1387", "Antminer S9j"),
    ("am1-s9se", "BM1393", "Antminer S9 SE"),
    ("am1-s9k", "BM1393", "Antminer S9k"),
    ("am1-s15", "BM1391", "Antminer S15"),
    ("am1-t15", "BM1391", "Antminer T15"),
    ("am2-s17plus", "BM1397", "Antminer S17+"),
    ("am2-t17", "BM1397", "Antminer T17"),
    ("am2-t17plus", "BM1397", "Antminer T17+"),
    ("am2-s17e", "BM1396", "Antminer S17e"),
    ("am2-t17e", "BM1396", "Antminer T17e"),
    ("am2-s19", "BM1398", "Antminer S19"),
    ("am2-s19pro", "BM1398", "Antminer S19 Pro"),
    ("am2-t19", "BM1398", "Antminer T19"),
    ("am2-s19a", "BM1398", "Antminer S19a"),
    ("am2-s19plus", "BM1398", "Antminer S19+"),
    ("am2-s19j", "BM1362", "Antminer S19j"),
    ("am3-s19jpro-aml", "BM1362", "Antminer S19j Pro"),
    ("am3-bb-s19jpro", "BM1362", "Antminer S19j Pro"),
    ("am3-s19jproplus", "BM1362", "Antminer S19j Pro+"),
    ("am3-s19xp", "BM1366", "Antminer S19 XP"),
    ("am3-s19jxp", "BM1366", "Antminer S19j XP"),
    ("am3-s21", "BM1368", "Antminer S21"),
    ("am3-s21pro", "BM1370", "Antminer S21 Pro"),
    ("am3-s21xp", "BM1370", "Antminer S21 XP"),
];

fn same_chip_literal(value: &str, expected: &str) -> bool {
    value.trim().eq_ignore_ascii_case(expected)
}

pub(super) fn declared_model_label(hw: &HardwareInfo) -> Option<&'static str> {
    // Preserve the public identity owner's exact unanimity semantics. Do not
    // parse legacy source strings or normalize arbitrary target aliases.
    let target = hw.identification.declared_board_target()?;
    let &(_, expected_chip, label) = DECLARED_MODELS.iter().find(|row| row.0 == target)?;
    let board = BoardDesc::lookup(target)?;
    if !same_chip_literal(&hw.chip_type, expected_chip)
        || AsicProtocolIdentity::from_chip_label(expected_chip) != Some(board.asic_protocol)
    {
        return None;
    }

    let mut has_asic_board_declaration = false;
    for evidence in &hw.identification.evidence {
        let board_declaration = matches!(
            evidence.source,
            HardwareIdentityEvidenceSource::Declared(DeclaredIdentitySource::BoardTarget)
        );
        if board_declaration {
            if evidence.claim != HardwareIdentityClaim::AsicFamily
                || evidence.source_value != target
                || !same_chip_literal(&evidence.resolved_value, expected_chip)
            {
                return None;
            }
            has_asic_board_declaration = true;
        }
        // An image declaration must not override a conflicting configured,
        // observed or measured ASIC claim. Protocol aliases are insufficient:
        // BM1398S remains a different literal from plain BM1398 here.
        if evidence.claim == HardwareIdentityClaim::AsicFamily
            && !same_chip_literal(&evidence.resolved_value, expected_chip)
        {
            return None;
        }
    }
    has_asic_board_declaration.then_some(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presentation_catalog_is_exact_registered_unique_and_protocol_consistent() {
        let mut targets = std::collections::HashSet::new();
        for &(target, chip, label) in DECLARED_MODELS {
            assert!(targets.insert(target));
            assert!(label.starts_with("Antminer "));
            assert_eq!(
                Some(
                    BoardDesc::lookup(target)
                        .expect("registered exact target")
                        .asic_protocol
                ),
                AsicProtocolIdentity::from_chip_label(chip)
            );
            let hw = HardwareInfo {
                chip_type: chip.to_string(),
                identification: crate::HardwareIdentification::from_evidence(
                    vec![crate::HardwareIdentityEvidence::declared_asic_board_target(
                        target, chip,
                    )],
                    None,
                ),
                ..Default::default()
            };
            assert_eq!(declared_model_label(&hw), Some(label));
        }
        assert!(!targets.contains("am2-s17p"));
        assert!(!targets.contains("am3-s19jproa"));
    }
}
