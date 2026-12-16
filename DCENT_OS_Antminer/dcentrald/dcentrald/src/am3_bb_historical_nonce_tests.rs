// Recreate return frames using the observed submit nonce and version bits.
// Midstate, result slot and flags are modeled because the capture only logs V1.
#[test]
fn b3_bb_historical_nonce_reconstruction_and_work_retirement() {
    use dcentrald_asic::bm1362::uart_transport::parse_bm1362_serial_nonce;
    use dcentrald_common::{AsicJobIdCursor, SerialWorkBookkeeping};
    use dcentrald_stratum::{work::validate_full_header, WorkGeneration};

    let capture: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/b3_bm1362_accepted_v1.json")).unwrap();
    let number = |value: &serde_json::Value| {
        u32::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let mut book = SerialWorkBookkeeping::<DispatchedWork>::with_depth_and_cursor(
        WORK_HISTORY_PER_ECHOED_JOB_ID,
        AsicJobIdCursor::serial_mining(JOB_ID_INCREMENT),
    );
    let version = number(&capture["notify"]["version"]);
    let mask = number(&capture["subscription"]["version_mask"]);
    for share in capture["shares"].as_array().unwrap() {
        let header = hex::decode(share["header"].as_str().unwrap()).unwrap();
        let raw_bits = u16::try_from(number(&share["version_bits"]) >> 13).unwrap();
        let nonce = number(&share["nonce"]);
        let id = book.job_ids.take_and_advance();
        let returned_slot = echoed_job_id(id);
        let mut response = [0xaa, 0x55, 0, 0, 0, 0, 0, returned_slot << 1, 0, 0, 0x80];
        response[2..6].copy_from_slice(&nonce.to_le_bytes());
        response[8..10].copy_from_slice(&raw_bits.to_be_bytes());
        let returned = parse_bm1362_serial_nonce(&response).unwrap();
        assert_ne!(returned.flags & 0x80, 0);
        assert_eq!((returned.job_id, returned.nonce), (returned_slot, nonce));
        book.history.push(
            returned_slot,
            DispatchedWork {
                work_generation: WorkGeneration { session: 1, job: 2 },
                pool_target_difficulty: capture["difficulty"].as_f64().unwrap(),
                job_id: share["job"].as_str().unwrap().to_owned(),
                extranonce2: share["extranonce2"].as_str().unwrap().to_owned(),
                ntime: number(&share["ntime"]),
                nbits: number(&capture["notify"]["nbits"]),
                version,
                version_mask: mask,
                prev_block_hash: header[4..36].try_into().unwrap(),
                merkle_root: header[36..68].try_into().unwrap(),
                share_target: hex::decode(share["pool_target"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            },
        );
        let work = book
            .history
            .iter_newest_first(returned.job_id)
            .next()
            .unwrap();
        let hashed =
            rolled_version_checked(work.version, work.version_mask, returned.version_bits_raw)
                .unwrap();
        assert_eq!(hashed, number(&share["hashed_version"]));
        assert_eq!(rolled_version_checked(version, 0, raw_bits), Some(hashed));
        assert!(rolled_version_checked(version, 1, raw_bits).is_none());
        let assembled = work.full_header(hashed, returned.nonce);
        assert_eq!(assembled.as_slice(), header.as_slice());
        assert!(validate_full_header(&assembled, &work.share_target));
        assert!(!validate_full_header(&assembled, &[0; 32]));
        assert!(book.seen.insert(returned.job_id, returned.nonce, raw_bits));
        assert!(!book.seen.insert(returned.job_id, returned.nonce, raw_bits));
        book.on_clean_jobs();
        assert!(book.history.is_empty_slot(returned.job_id));
    }
}
