use super::*;

fn entry() -> WorkEntry {
    WorkEntry {
        generation: 11,
        work_generation: dcentrald_stratum::WorkGeneration::UNTRACKED,
        pool_target_difficulty: 1.0,
        job_id: "header-version-dedup".to_string(),
        extranonce2: "00000000".to_string(),
        ntime: 0x65a0_b1c2,
        nbits: 0x1703_4219,
        version: 0x2000_0000,
        version_mask: 0x1fff_e000,
        share_target: [0xff; 32],
        prev_block_hash: [0x11; 32],
        merkle_root: [0x22; 32],
    }
}

// This fixture calls the same reconstruction, CPU header/target validation,
// pool-version permission and consumed admission helper as the native loop.
// The easiest target exercises software acceptance, not a hardware share claim.
fn validate_and_admit(
    engine: &mut SerialMiningEngineBookkeeping,
    entry: &WorkEntry,
    nonce: u32,
    raw_version: u16,
    response_midstate: u8,
    chip_id: u16,
) -> Option<(bool, [u8; 80], u32)> {
    let (_, effective, header) = serial_find_pool_share(
        std::iter::once(entry), nonce, raw_version, false, response_midstate, false,
    )?;
    let admitted = serial_admit_validated_share(
        engine, entry, nonce, response_midstate, effective, chip_id, false,
    );
    Some((admitted, header, effective))
}

#[test]
fn s21_distinct_validated_versions_with_same_nonce_and_metadata_are_both_admitted() {
    for chip_id in [0x1368, 0x1370] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let entry = entry();
        let a = validate_and_admit(&mut engine, &entry, 0x1234_5678, 1, 7, chip_id).unwrap();
        let b = validate_and_admit(&mut engine, &entry, 0x1234_5678, 2, 7, chip_id).unwrap();
        assert!(a.0 && b.0, "different full headers are distinct shares");
        assert_ne!(a.2, b.2);
        assert_ne!(a.1, b.1);
        assert_ne!(serial_full_header_hash_be(&a.1), serial_full_header_hash_be(&b.1));
        assert!(!validate_and_admit(&mut engine, &entry, 0x1234_5678, 1, 7, chip_id).unwrap().0);
        assert_eq!(engine.seen.len(), 2);
    }
}

#[test]
fn s21_identical_header_is_duplicate_even_when_response_midstate_changes() {
    for chip_id in [0x1368, 0x1370] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let entry = entry();
        let a = validate_and_admit(&mut engine, &entry, 99, 0x1234, 1, chip_id).unwrap();
        let b = validate_and_admit(&mut engine, &entry, 99, 0x1234, 2, chip_id).unwrap();
        assert!(a.0);
        assert!(!b.0, "metadata aliases cannot re-admit the same header");
        assert_eq!(a.1, b.1);
        assert_eq!(serial_full_header_hash_be(&a.1), serial_full_header_hash_be(&b.1));
        assert_eq!(engine.seen.len(), 1);
    }
}

#[test]
fn s21_effective_version_is_not_truncated_to_either_raw_byte() {
    for chip_id in [0x1368, 0x1370] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let entry = entry();
        for raw_version in [0x0001, 0x0101, 0x0102] {
            assert!(validate_and_admit(&mut engine, &entry, 99, raw_version, 0, chip_id).unwrap().0);
        }
        assert_eq!(engine.seen.len(), 3);
    }
}

#[test]
fn s21_generation_and_nonce_remain_independent_admission_fields() {
    for chip_id in [0x1368, 0x1370] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let mut entry = entry();
        assert!(validate_and_admit(&mut engine, &entry, 1, 1, 0, chip_id).unwrap().0);
        assert!(validate_and_admit(&mut engine, &entry, 2, 1, 0, chip_id).unwrap().0);
        entry.generation += 1;
        assert!(validate_and_admit(&mut engine, &entry, 1, 1, 0, chip_id).unwrap().0);
        assert_eq!(engine.seen.len(), 3);
    }
}

#[test]
fn s21_pool_forbidden_version_never_enters_admission_set() {
    for chip_id in [0x1368, 0x1370] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let mut entry = entry();
        entry.version_mask = 0;
        let effective = serial_rolled_version(&entry, 1, false, 0, false).unwrap();
        let header = serial_build_header(&entry, effective, 1);
        assert!(dcentrald_stratum::share_pipeline::validate_full_header(&header, &entry.share_target));
        assert!(!serial_pool_version_admitted(&entry, effective, false, false));
        assert!(validate_and_admit(&mut engine, &entry, 1, 1, 0, chip_id).is_none());
        assert!(engine.seen.is_empty());
        assert!(validate_and_admit(&mut engine, &entry, 1, 0, 0, chip_id).unwrap().0);
    }
}

#[test]
fn s21_target_invalid_header_never_enters_admission_set() {
    for chip_id in [0x1368, 0x1370] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let mut entry = entry();
        entry.share_target = [0; 32];
        let effective = serial_rolled_version(&entry, 1, false, 0, false).unwrap();
        assert!(serial_pool_version_admitted(&entry, effective, false, false));
        assert!(validate_and_admit(&mut engine, &entry, 1, 1, 0, chip_id).is_none());
        assert!(engine.seen.is_empty());
    }
}

#[test]
fn older_and_unqualified_families_keep_exact_legacy_midstate_admission() {
    for chip_id in [0x1362, 0x1366, 0x1398, 0x1373, 0xffff] {
        let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
        let entry = entry();
        assert!(serial_admit_validated_share(
            &mut engine, &entry, 1, 3, 0x2000_2000, chip_id, false,
        ));
        assert!(!serial_admit_validated_share(
            &mut engine, &entry, 1, 3, 0x2000_4000, chip_id, false,
        ));
        assert!(serial_admit_validated_share(
            &mut engine, &entry, 1, 4, 0x2000_2000, chip_id, false,
        ));
    }
}

#[test]
fn production_consumes_admission_after_pool_guard_before_submission() {
    let source = include_str!("serial_mining.rs");
    let (_, tail) = source.split_once("let resolved_share = {").unwrap();
    let (lookup, branch) = tail.split_once("if let Some((entry, rolled_version, header, resolved_job_id, attribution)) =")
        .expect("validated resolved-share production branch");
    assert!(lookup.contains("serial_find_pool_share(\n                                work_history.iter_newest_first(jid),"));
    let resolve = source.split_once("fn serial_find_pool_share<'a>(").unwrap().1
        .split_once("\n}").unwrap().0;
    let hash = resolve.find("validate_full_header(&header, &candidate.share_target)").unwrap();
    let pool = resolve.find("&& serial_pool_version_admitted(candidate, version, is_bm1398, is_bm1366)").unwrap();
    let accepted = resolve.find(".then_some((candidate, version, header))").unwrap();
    assert!(hash < pool && pool < accepted);
    let admission = branch.find("if !serial_admit_validated_share(").unwrap();
    let submission = branch.find("let share = dcentrald_stratum::types::ValidShare").unwrap();
    assert!(admission < submission);
    let call = &branch[admission..submission];
    assert!(call.contains("rolled_version,"));
    assert!(call.contains("resolved_chip_id,"));
    assert!(call.contains("is_bm1366_xp,"));
}

fn genesis_entry(job_id: &str, base_version: u32, version_mask: u32, generation: u64) -> WorkEntry {
    WorkEntry {
        generation,
        work_generation: dcentrald_stratum::WorkGeneration {
            session: 1,
            job: generation,
        },
        pool_target_difficulty: 256.0,
        job_id: job_id.to_string(),
        extranonce2: "00000000".to_string(),
        ntime: 1_231_006_505,
        nbits: 0x1d00_ffff,
        version: base_version,
        version_mask,
        share_target: dcentrald_stratum::work::difficulty_to_target(256.0),
        prev_block_hash: [0; 32],
        merkle_root: [
            0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76,
            0x8f, 0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa,
            0x4b, 0x1e, 0x5e, 0x4a,
        ],
    }
}

#[test]
fn s21_earlier_payable_work_survives_same_slot_unsubmittable_match() {
    const NONCE: u32 = 2_083_236_893;
    const GENESIS_HASH: [u8; 32] = [
        0, 0, 0, 0, 0, 0x19, 0xd6, 0x68, 0x9c, 0x08, 0x5a, 0xe1, 0x65, 0x83, 0x1e, 0x93, 0x4f,
        0xf7, 0x63, 0xae, 0x46, 0xa2, 0xa6, 0xc1, 0x72, 0xb3, 0xf1, 0xb6, 0x0a, 0x8c, 0xe2, 0x6f,
    ];

    for chip_id in [0x1368, 0x1370] {
        for mask in [0, 0x4000] {
            let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
            let older_ticket = engine.take_dispatch();
            for _ in 0..15 {
                engine.take_dispatch();
            }
            let newer_ticket = engine.take_dispatch();
            assert_eq!(newer_ticket.job_id, older_ticket.job_id);

            let mut history = WorkHistoryRing::with_default_depth();
            let older = genesis_entry("older-payable", 1, mask, older_ticket.generation);
            let newer = genesis_entry("newer-unsubmittable", 0x2001, mask, newer_ticket.generation);
            for candidate in [&older, &newer] {
                let rolled = serial_rolled_version(candidate, 0, false, 0, false).unwrap();
                assert_eq!(rolled, 1);
                let header = serial_build_header(candidate, rolled, NONCE);
                assert_eq!(serial_full_header_hash_be(&header), GENESIS_HASH);
                assert!(dcentrald_stratum::share_pipeline::validate_full_header(
                    &header,
                    &candidate.share_target
                ));
            }
            assert!(!serial_pool_version_admitted(&newer, 1, false, false));
            history.push(older_ticket.job_id, older);
            history.push(newer_ticket.job_id, newer);
            let (entry, version, header) = serial_find_pool_share(
                history.iter_newest_first(newer_ticket.job_id),
                NONCE,
                0,
                false,
                0,
                false,
            )
            .expect("older candidate remains payable");
            assert_eq!(entry.job_id, "older-payable");
            assert_eq!(entry.generation, older_ticket.generation);
            assert_eq!(entry.work_generation.job, older_ticket.generation);
            assert!(serial_admit_validated_share(
                &mut engine,
                entry,
                NONCE,
                0,
                version,
                chip_id,
                false,
            ));
            let bits = dcentrald_stratum::work::bip310_version_bits(version, entry.version_mask);
            let wire_version = bits.as_deref().map_or(entry.version, |field| {
                (entry.version & !mask) | (u32::from_str_radix(field, 16).unwrap() & mask)
            });
            assert_eq!(serial_build_header(entry, wire_version, NONCE), header);
        }
    }
}

#[test]
fn bm1366_xp_validated_rolled_versions_both_admit_and_repeat_headers_dedup() {
    const NONCE: u32 = 0x1234_56b9;
    let mut engine = SerialMiningEngineBookkeeping::serial_mining(24);
    let mut work = entry();
    work.generation = engine.take_dispatch().generation;
    work.share_target[..2].fill(0);

    for (raw_version, effective_version, wire_bits, expected_hash) in [
        (
            0x0853,
            0x210a_6000,
            "010a6000",
            "000073061c66cd46c04c93482175b011d71f572ff708abad5bdf0260427a5d9b",
        ),
        (
            0x11cb,
            0x2239_6000,
            "02396000",
            "0000a8f0c6f383014fd2546b421d198deafd5f8dba49e1fb3ce34b960014f51b",
        ),
    ] {
        let (_, version, header) =
            serial_find_pool_share(std::iter::once(&work), NONCE, raw_version, false, 2, false)
                .expect("independently hashed fixture meets the pool target");
        assert_eq!(version, effective_version);
        assert_eq!(
            hex::encode(serial_full_header_hash_be(&header)),
            expected_hash
        );
        assert_eq!(
            dcentrald_stratum::work::bip310_version_bits(version, work.version_mask).as_deref(),
            Some(wire_bits),
        );
        assert!(serial_admit_validated_share(
            &mut engine, &work, NONCE, 2, version, 0x1366, true,
        ));
    }
    assert_eq!(engine.seen.len(), 2);
    for version in [0x210a_6000, 0x2239_6000] {
        assert!(!serial_admit_validated_share(
            &mut engine, &work, NONCE, 9, version, 0x1366, true,
        ));
    }
}

#[test]
fn s21_no_pool_share_when_the_only_hash_match_is_unsubmittable() {
    let entry = genesis_entry("unsubmittable", 0x2001, 0, 11);
    assert!(
        serial_find_pool_share(std::iter::once(&entry), 2_083_236_893, 0, false, 0, false)
            .is_none()
    );
}

#[test]
fn s21_newest_expressible_target_match_keeps_priority() {
    let newer = genesis_entry("newer", 1, 0, 12);
    let older = genesis_entry("older", 1, 0, 11);
    let candidates = [&newer, &older];
    let (entry, _, _) =
        serial_find_pool_share(candidates.into_iter(), 2_083_236_893, 0, false, 0, false).unwrap();
    assert_eq!(entry.job_id, "newer");
    assert!(serial_find_pool_share(candidates.into_iter(), 0, 0, false, 0, false).is_none());
}
