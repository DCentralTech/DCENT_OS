//! Exercise the actual packed-work selector with a hash-valid simulation return.
use super::*;

#[test]
fn packed_version_requires_reproducible_pool_header() {
    let v: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../"
    ))).unwrap();
    let control = &v["fractional_control"];
    let header = hex::decode(control["header"].as_str().unwrap()).unwrap();
    let word = |i| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
    let nonce = word(76);
    let mut entry = WorkEntry {
        generation: 1,
        work_generation: dcentrald_stratum::WorkGeneration::UNTRACKED,
        pool_target_difficulty: control["set_difficulty"].as_f64().unwrap(),
        job_id: "b4-400002".into(),
        extranonce2: "0000".into(),
        ntime: word(68),
        nbits: word(72),
        version: 4,
        version_mask: 0x6000,
        share_target: dcentrald_stratum::work::difficulty_to_target_with_policy(
            control["set_difficulty"].as_f64().unwrap(), true),
        prev_block_hash: header[4..36].try_into().unwrap(),
        merkle_root: header[36..68].try_into().unwrap(),
    };
    let select = |entry: &WorkEntry| {
        serial_find_pool_share(std::iter::once(entry), nonce, 2, false, 0, true)
            .map(|(_, _, header)| header)
    };
    assert_eq!(select(&entry).unwrap().as_slice(), header.as_slice());
    entry.version_mask = 0x2000;
    assert!(select(&entry).is_none(), "out-of-mask result reached the submit selector");
}

#[test]
fn xp_payable_return_uses_current_history_and_credits_once() {
    let job: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../"
    ))).unwrap();
    let profile = modern_s21_profile("am3-s19xp", dcentrald_common::AsicProtocolIdentity::Bm1366);
    assert!(profile.is_some());
    for case in [&job, &job["fractional_control"]] {
        let expected = hex::decode(case["header"].as_str().unwrap()).unwrap();
        let word = |i| u32::from_le_bytes(expected[i..i + 4].try_into().unwrap());
        let mut engine = bm1366_xp_bookkeeping(BM1366_XP_JOB_ID_INC);
        let pinned = &case["simulated_xp_uart"];
        let id = pinned["work_id"].as_u64().unwrap() as u8;
        let ticket = (0..32).map(|_| engine.take_dispatch()).find(|t| t.job_id == id).unwrap();
        let difficulty = case["set_difficulty"].as_f64().unwrap();
        let mut entry = WorkEntry {
            generation: ticket.generation,
            work_generation: dcentrald_stratum::WorkGeneration { session: 1, job: 1 },
            pool_target_difficulty: difficulty,
            job_id: job["notify"]["params"][0].as_str().unwrap().into(),
            extranonce2: case["submit"]["params"][2].as_str().unwrap().into(),
            version: u32::from_str_radix(job["notify"]["params"][5].as_str().unwrap(), 16).unwrap(),
            ntime: word(68),
            nbits: word(72),
            version_mask: 0x6000,
            share_target: dcentrald_stratum::work::difficulty_to_target_with_policy(difficulty, true),
            prev_block_hash: expected[4..36].try_into().unwrap(),
            merkle_root: expected[36..68].try_into().unwrap(),
        };
        let body = serial_native_full_header_work(profile, id, entry.version, entry.nbits,
            entry.ntime, &entry.merkle_root, &entry.prev_block_hash);
        let mut tx = vec![0x55, 0xaa];
        tx.extend_from_slice(&body);
        tx.extend_from_slice(&dcentrald_hal::serial_chain::crc16_public(&body).to_be_bytes());
        assert_eq!(hex::encode(tx), pinned["tx"].as_str().unwrap());
        let rx = hex::decode(pinned["rx"].as_str().unwrap()).unwrap();
        let nonce = u32::from_le_bytes(rx[2..6].try_into().unwrap());
        let raw = u16::from_be_bytes(rx[8..10].try_into().unwrap());
        let rx_id = serial_full_header_job_id(rx[7], true);
        assert_eq!(rx_id, id);
        let mut history = WorkHistoryRing::with_default_depth();
        history.push(id, entry.clone());
        let (hit, rolled, header) = serial_find_pool_share(history.iter_newest_first(rx_id),
            nonce, raw, false, 0, false).unwrap();
        assert_eq!(&header[..], &expected[..]);
        assert!(serial_admit_validated_share(&mut engine, hit, nonce, 0, rolled, 0x1366, true));
        assert!(!serial_admit_validated_share(&mut engine, hit, nonce, 1, rolled, 0x1366, true));
        entry.version_mask = 0;
        assert!(serial_find_pool_share(std::iter::once(&entry), nonce, raw, false, 0, false).is_none());
    }
}

#[test]
fn nonclean_reused_bm1368_id_selects_older_payable_work_until_clean() {
    let case: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../"
    ))).unwrap();
    let header = hex::decode(case["header"].as_str().unwrap()).unwrap();
    let word = |offset: usize| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    let difficulty = case["set_difficulty"].as_f64().unwrap();
    let mut engine = SerialMiningEngineBookkeeping::serial_mining(serial_job_id_increment(0x1368, false).unwrap());
    let first = engine.take_dispatch();
    let known = WorkEntry {
        generation: first.generation,
        work_generation: dcentrald_stratum::WorkGeneration { session: 1, job: 1 },
        pool_target_difficulty: difficulty,
        job_id: case["notify"]["params"][0].as_str().unwrap().into(),
        extranonce2: "0000".into(),
        version: u32::from_str_radix(case["notify"]["params"][5].as_str().unwrap(), 16).unwrap(),
        version_mask: 0x6000,
        ntime: word(68),
        nbits: word(72),
        share_target: dcentrald_stratum::work::difficulty_to_target(difficulty),
        prev_block_hash: header[4..36].try_into().unwrap(),
        merkle_root: header[36..68].try_into().unwrap(),
    };
    let mut history = WorkHistoryRing::with_default_depth();
    history.push(first.job_id, known.clone());
    let wrapped = (0..256).map(|_| engine.take_dispatch())
        .find(|ticket| ticket.job_id == first.job_id).expect("work byte must be reused");
    assert!(wrapped.generation > first.generation);
    let mut later = known.clone();
    later.generation = wrapped.generation;
    later.work_generation.job += 1;
    later.job_id.push_str("-later");
    later.merkle_root[0] ^= 1;
    let nonce = word(76);
    assert!(serial_find_pool_share(std::iter::once(&later), nonce, 0, false, 0, false).is_none());
    history.push(wrapped.job_id, later);
    let (matched, version, rebuilt) = serial_find_pool_share(
        history.iter_newest_first(wrapped.job_id), nonce, 0, false, 0, false,
    ).expect("valid delayed response must match the older work");
    assert_eq!(matched.work_generation, known.work_generation);
    assert_eq!(matched.job_id, known.job_id);
    assert_eq!(rebuilt.as_slice(), header.as_slice());
    assert!(serial_admit_validated_share(&mut engine, matched, nonce, 0, version, 0x1368, false));
    assert!(!serial_admit_validated_share(&mut engine, matched, nonce, 1, version, 0x1368, false));
    history.clear_all();
    engine.on_clean_jobs();
    assert!(serial_find_pool_share(
        history.iter_newest_first(first.job_id), nonce, 0, false, 0, false,
    ).is_none());
}
