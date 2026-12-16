use super::super::{fixture, prepare};
use super::*;
use dcentrald_stratum::{
    types::{JobTemplate, StratumConfig, StratumStatus},
    StratumV1Client,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
};

fn limits() -> ReplayLimits {
    ReplayLimits {
        publications: 16,
        returns: 64,
        retained_payload_bytes: 1024 * 1024,
    }
}

fn ledger() -> OfflinePublicationLedger {
    OfflinePublicationLedger::new_isolated_capture(limits()).unwrap()
}

fn entry(job_word: u32, nonce2: u64) -> [u8; 64] {
    let mut raw = [0; 64];
    for (index, byte) in raw.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(13).wrapping_add(7);
    }
    raw[..4].copy_from_slice(&job_word.to_le_bytes());
    raw[8..16].copy_from_slice(&nonce2.to_le_bytes());
    raw
}

fn complete(ledger: &mut OfflinePublicationLedger, receipt: &PublicationReceipt, payload: &[u8]) {
    ledger
        .complete_for_replay(receipt, 7, &[3], payload)
        .unwrap();
}

#[test]
fn pool_handoff_checks_receipt_target_generation_and_cross_chain_duplicates() {
    let (job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let second_chain = PreparedJob::from_pool_job(&job, 4, history.history_index).unwrap();
    let mut journal = ledger();
    let publication = journal.stage(7, vec![prepared, second_chain]).unwrap();
    let raw = entry(7, history.nonce2);
    let current = job.work_generation;
    let pending = journal
        .observe_return(fifo, history.history_index, &raw, current)
        .unwrap();
    journal
        .complete_for_replay(&publication, 7, &[3, 4], &payload)
        .unwrap();
    let first = journal
        .observe_return(fifo, history.history_index, &raw, current)
        .unwrap();
    let mut other_fifo = fifo;
    other_fifo[0] = (other_fifo[0] & !0xf) | 4;
    let second = journal
        .observe_return(other_fifo, history.history_index, &raw, current)
        .unwrap();
    // A different chain can legitimately report the same complete header.
    assert!(
        !journal
            .observation(&second)
            .unwrap()
            .resolution
            .as_ref()
            .unwrap()
            .duplicate
    );
    assert!(matches!(
        journal.take_pool_share(&pending, current, "test.worker"),
        Err(ReplayError::IncompletePublication)
    ));
    assert!(matches!(
        ledger().take_pool_share(&first, current, "test.worker"),
        Err(ReplayError::ForeignReceipt)
    ));
    let newer = WorkGeneration {
        job: current.job + 1,
        ..current
    };
    assert!(matches!(
        journal.take_pool_share(&first, newer, "test.worker"),
        Err(ReplayError::Header(
            QualificationError::SupersededGeneration
        ))
    ));
    let mut wrong_nonce = fifo;
    wrong_nonce[1] ^= 1;
    let below_target = journal
        .observe_return(wrong_nonce, history.history_index, &raw, current)
        .unwrap();
    assert!(matches!(
        journal.take_pool_share(&below_target, current, "test.worker"),
        Err(ReplayError::BelowPoolTarget)
    ));
    journal
        .take_pool_share(&first, current, "test.worker")
        .unwrap();
    for receipt in [&first, &second] {
        assert!(matches!(
            journal.take_pool_share(receipt, current, "test.worker"),
            Err(ReplayError::DuplicatePoolHeader)
        ));
    }
}

fn pool_header(job: &JobTemplate, mask: u32, submit: &[Value]) -> [u8; 80] {
    // Reconstruct from the pool's own job and the network payload, independent
    // of the firmware's FIFO, history, work builder and header helpers.
    let nonce2 = hex::decode(submit[2].as_str().unwrap()).unwrap();
    assert_eq!(nonce2.len(), job.extranonce2_size);
    let coinbase = [
        job.coinbase1.as_slice(),
        &job.extranonce1,
        &nonce2,
        &job.coinbase2,
    ]
    .concat();
    let mut root: [u8; 32] = Sha256::digest(Sha256::digest(coinbase)).into();
    for branch in &job.merkle_branches {
        let mut inner = Sha256::new();
        inner.update(root);
        inner.update(branch);
        root = Sha256::digest(inner.finalize()).into();
    }
    let word = |index: usize| {
        let raw = submit[index].as_str().unwrap();
        assert_eq!(raw.len(), 8);
        u32::from_str_radix(raw, 16).unwrap()
    };
    let version_bits = word(5);
    assert_eq!(version_bits & !mask, 0);
    let version = (job.version & !mask) | version_bits;
    let mut header = [0; 80];
    header[..4].copy_from_slice(&version.to_le_bytes());
    for (output, pool) in header[4..36]
        .chunks_exact_mut(4)
        .zip(job.prev_block_hash.chunks_exact(4))
    {
        output.copy_from_slice(&u32::from_be_bytes(pool.try_into().unwrap()).to_le_bytes());
    }
    header[36..68].copy_from_slice(&root);
    header[68..72].copy_from_slice(&word(3).to_le_bytes());
    header[72..76].copy_from_slice(&job.nbits.to_le_bytes());
    header[76..].copy_from_slice(&word(4).to_le_bytes());
    header
}

#[tokio::test]
async fn replayed_u2h_return_is_independently_accepted_by_stratum_v1_pool() {
    const WORKER: &str = "s23e.test";
    const MASK: u32 = 0x1fff_e000;
    const POOL_DIFFICULTY: f64 = 64.0;
    let (oracle, history, fifo, expected_header, expected_hash) = fixture(0);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config: StratumConfig = serde_json::from_value(json!({
        "pool1": {
            "url": format!("stratum+tcp://{}", listener.local_addr().unwrap()),
            "worker": WORKER,
            "password": "x",
        },
        "version_rolling": true,
        "version_rolling_mask": MASK,
        "donation": {"enabled": false},
    }))
    .unwrap();
    let (job_tx, mut job_rx) = mpsc::channel(8);
    let (share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, mut status_rx) = mpsc::channel(32);
    let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

    let pool = async {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        for method in [
            "mining.configure",
            "mining.subscribe",
            "mining.authorize",
            "mining.extranonce.subscribe",
        ] {
            let request: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(request["method"], method);
            let result = match method {
                "mining.configure" => json!({
                    "version-rolling": true,
                    "version-rolling.mask": format!("{MASK:08x}"),
                }),
                "mining.subscribe" => json!([[], hex::encode(&oracle.extranonce1), 4]),
                "mining.authorize" => {
                    assert_eq!(request["params"][0], WORKER);
                    json!(true)
                }
                "mining.extranonce.subscribe" => json!(true),
                _ => unreachable!(),
            };
            let response = json!({"id": request["id"], "result": result, "error": null});
            writer
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        }
        for message in [
            json!({"id": null, "method": "mining.set_difficulty", "params": [POOL_DIFFICULTY]}),
            json!({"id": null, "method": "mining.notify", "params": [
                oracle.job_id, hex::encode(oracle.prev_block_hash),
                hex::encode(&oracle.coinbase1), hex::encode(&oracle.coinbase2),
                oracle.merkle_branches.iter().map(hex::encode).collect::<Vec<_>>(),
                format!("{:08x}", oracle.version), format!("{:08x}", oracle.nbits),
                format!("{:08x}", oracle.ntime), true
            ]}),
        ] {
            writer
                .write_all(format!("{message}\n").as_bytes())
                .await
                .unwrap();
        }
        let request: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(request["method"], "mining.submit");
        let submit = request["params"].as_array().unwrap();
        assert_eq!(submit.len(), 6);
        assert_eq!(submit[0], WORKER);
        assert_eq!(submit[1], oracle.job_id);
        assert_eq!(submit[5], "00000000");
        let header = pool_header(&oracle, MASK, submit);
        assert_eq!(header, expected_header);
        let mut hash: [u8; 32] = Sha256::digest(Sha256::digest(header)).into();
        hash.reverse();
        assert_eq!(hash, expected_hash);
        let accepted = json!({"id": request["id"], "result": true, "error": null});
        writer
            .write_all(format!("{accepted}\n").as_bytes())
            .await
            .unwrap();
    };

    let dispatcher = async {
        let job = loop {
            let value = job_rx.recv().await.unwrap();
            if !value.is_flush_only() {
                break value;
            }
        };
        assert_eq!(job.version_mask, MASK);
        assert_eq!(job.pool_difficulty, POOL_DIFFICULTY);
        let mut journal = ledger();
        let prepared =
            PreparedJob::from_pool_job(&job, history.chain_selector, history.history_index)
                .unwrap();
        let payload = prepared.payload().bytes().to_vec();
        let publication = journal.stage(7, vec![prepared]).unwrap();
        complete(&mut journal, &publication, &payload);
        let captured = journal
            .observe_return(
                fifo,
                history.history_index,
                &entry(7, history.nonce2),
                job.work_generation,
            )
            .unwrap();
        let share = journal
            .take_pool_share(&captured, job.work_generation, WORKER)
            .unwrap();
        share_tx.send(share).await.unwrap();
        loop {
            match status_rx.recv().await.unwrap() {
                StratumStatus::ShareAccepted {
                    job_id,
                    pool_target_difficulty,
                    achieved_difficulty,
                    meta,
                } => {
                    let share = meta.unwrap().share;
                    assert_eq!(job_id, job.job_id);
                    assert_eq!(share.work_generation, job.work_generation);
                    assert_eq!(share.worker_name, WORKER);
                    assert_eq!(share.version_bits.as_deref(), Some("00000000"));
                    assert_eq!(pool_target_difficulty, POOL_DIFFICULTY);
                    assert!(achieved_difficulty.unwrap() > pool_target_difficulty);
                    break;
                }
                StratumStatus::ShareRejected { error_msg, .. } => {
                    panic!("reference pool rejected share: {error_msg}");
                }
                _ => {}
            }
        }
    };

    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(pool, dispatcher) }) => {
            result.expect("S23e loopback pool qualification timed out");
        }
        _ = client.run() => panic!("Stratum client exited before loopback acceptance"),
    }
}

#[test]
fn history_decoder_preserves_all_opaque_bytes_and_exact_little_endian_words() {
    let raw = entry(0x1122_3344, 0x0123_4567_89ab_cdef);
    let decoded = decode_history_entry(&raw).unwrap();
    assert_eq!(decoded.raw, raw);
    assert_eq!(decoded.job_word, 0x1122_3344);
    assert_eq!(decoded.nonce2, 0x0123_4567_89ab_cdef);
    assert_eq!(
        &decoded.raw[8..16],
        &[0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]
    );
    assert_eq!(
        decode_history_entry(&raw[..63]),
        Err(ReplayError::WrongEntryLength)
    );
    assert_eq!(
        decode_history_entry(&[0; 65]),
        Err(ReplayError::WrongEntryLength)
    );
}

#[test]
fn fifteen_bit_bounds_hold_even_when_a_capture_contains_job_buffers() {
    let mut backing = vec![0; 16 * 1024 * 1024];
    let first = entry(3, 0x1234);
    let last = entry(4, 0x0123_4567_89ab_cdef);
    backing[..64].copy_from_slice(&first);
    backing[HISTORY_BYTES - 64..HISTORY_BYTES].copy_from_slice(&last);
    backing[HISTORY_BYTES..HISTORY_BYTES + 64].copy_from_slice(&entry(5, 6));
    assert_eq!(select_history_entry(&backing, 0).unwrap().raw, first);
    assert_eq!(select_history_entry(&backing, 0x7fff).unwrap().raw, last);
    for slot in [0x8000, 0xffff] {
        assert_eq!(
            select_history_entry(&backing, slot),
            Err(ReplayError::SlotOutOfRange)
        );
    }
    assert_eq!(
        select_history_entry(&backing[..HISTORY_BYTES - 1], 0x7fff),
        Err(ReplayError::EntryOutsideBacking)
    );
}

#[test]
fn completed_publications_join_both_frozen_mainnet_header_oracles() {
    let mut ledger = ledger();
    for index in 0..2 {
        let (job, mut history, mut fifo, expected_header, expected_hash) = fixture(index);
        history.history_index += index as u16;
        fifo[0] = (fifo[0] & 0xffff) | ((u32::from(history.history_index) | 0x8000) << 16);
        let prepared = prepare(&job, &history);
        let payload = prepared.payload().bytes().to_vec();
        let receipt = ledger.stage(7, vec![prepared]).unwrap();
        let raw = entry(7, history.nonce2);
        let pending = ledger
            .observe_return(fifo, history.history_index, &raw, job.work_generation)
            .unwrap();
        assert!(matches!(
            ledger.observation(&pending).unwrap().resolution,
            Err(ReplayError::IncompletePublication)
        ));
        complete(&mut ledger, &receipt, &payload);
        // A later completion never retroactively rewrites the earlier record.
        assert!(matches!(
            ledger.observation(&pending).unwrap().resolution,
            Err(ReplayError::IncompletePublication)
        ));
        let observed = ledger
            .observe_return(fifo, history.history_index, &raw, job.work_generation)
            .unwrap();
        let observed = ledger.observation(&observed).unwrap();
        let qualified = observed.resolution.as_ref().unwrap();
        assert_eq!(qualified.publication_sequence, index as u64 + 1);
        assert_eq!(qualified.header.header, expected_header);
        assert_eq!(qualified.header.hash_be, expected_hash);
        assert!(qualified.header.meets_pool_target);
        assert!(!qualified.duplicate);
        assert_eq!(observed.raw_fifo, fifo);
        assert_eq!(observed.history.raw, raw);
    }
}

#[test]
fn wrong_or_foreign_completion_never_promotes_pending_work() {
    let (job, history, _, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let mut ledger = ledger();
    let receipt = ledger.stage(7, vec![prepared]).unwrap();
    let mut wrong = payload.clone();
    wrong[0] ^= 1;
    assert_eq!(
        ledger.complete_for_replay(&receipt, 7, &[3], &wrong),
        Err(ReplayError::CompletionMismatch)
    );
    assert_eq!(
        ledger.complete_for_replay(&receipt, 0x107, &[3], &payload),
        Err(ReplayError::CompletionMismatch)
    );
    assert_eq!(
        ledger.complete_for_replay(&receipt, 7, &[2], &payload),
        Err(ReplayError::CompletionMismatch)
    );
    assert_eq!(
        ledger.complete_for_replay(&receipt, 7, &[3, 3], &payload),
        Err(ReplayError::CompletionMismatch)
    );
    let mut other = OfflinePublicationLedger::new_isolated_capture(limits()).unwrap();
    let foreign = other.stage(7, vec![prepare(&job, &history)]).unwrap();
    assert_eq!(
        ledger.complete_for_replay(&foreign, 7, &[3], &payload),
        Err(ReplayError::ForeignReceipt)
    );
    assert_eq!(
        ledger.publication(&receipt).unwrap().state,
        PublicationState::Pending
    );
    complete(&mut ledger, &receipt, &payload);
    assert_eq!(
        ledger.complete_for_replay(&receipt, 7, &[3], &payload),
        Err(ReplayError::WrongPublicationState)
    );
}

#[test]
fn failed_publication_and_its_raw_return_stay_retained() {
    let (job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let mut ledger = ledger();
    let receipt = ledger.stage(7, vec![prepared]).unwrap();
    ledger.fail_for_replay(&receipt).unwrap();
    let raw = entry(7, history.nonce2);
    let observed = ledger
        .observe_return(fifo, history.history_index, &raw, job.work_generation)
        .unwrap();
    assert!(matches!(
        ledger.observation(&observed).unwrap().resolution,
        Err(ReplayError::FailedPublication)
    ));
    assert_eq!(ledger.observation(&observed).unwrap().history.raw, raw);
    assert_eq!(
        ledger.complete_for_replay(&receipt, 7, &[3], &payload),
        Err(ReplayError::WrongPublicationState)
    );
    assert_eq!(
        ledger.stage(7, vec![prepare(&job, &history)]).unwrap_err(),
        ReplayError::SlotAlreadyUsed
    );
}

#[test]
fn ack_and_numeric_pool_generation_changes_never_retire_a_slot() {
    let (mut job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let mut ledger = ledger();
    let published = ledger.stage(7, vec![prepared]).unwrap();
    complete(&mut ledger, &published, &payload);
    let observed = ledger
        .observe_return(
            fifo,
            history.history_index,
            &entry(7, history.nonce2),
            job.work_generation,
        )
        .unwrap();
    ledger.acknowledge(&observed).unwrap();
    assert!(ledger.observation(&observed).unwrap().acknowledged);
    assert_eq!(
        ledger.acknowledge(&observed),
        Err(ReplayError::AlreadyAcknowledged)
    );
    job.work_generation.session += 1;
    job.work_generation.job += 1;
    assert_eq!(
        ledger.stage(7, vec![prepare(&job, &history)]).unwrap_err(),
        ReplayError::SlotAlreadyUsed
    );
    let late = ledger
        .observe_return(
            fifo,
            history.history_index,
            &entry(7, history.nonce2),
            job.work_generation,
        )
        .unwrap();
    assert!(matches!(
        ledger.observation(&late).unwrap().resolution,
        Err(ReplayError::Header(
            QualificationError::SupersededGeneration
        ))
    ));
    // Only a separate explicitly isolated input journal has a fresh namespace.
    let mut isolated = OfflinePublicationLedger::new_isolated_capture(limits()).unwrap();
    let fresh = isolated.stage(7, vec![prepare(&job, &history)]).unwrap();
    assert_eq!(
        isolated.complete_for_replay(&published, 7, &[3], &payload),
        Err(ReplayError::ForeignReceipt)
    );
    assert!(matches!(
        isolated.observation(&observed),
        Err(ReplayError::ForeignReceipt)
    ));
    assert_eq!(
        isolated.acknowledge(&observed),
        Err(ReplayError::ForeignReceipt)
    );
    complete(&mut isolated, &fresh, &payload);
}

#[test]
fn rejected_fifo_history_and_header_observations_preserve_every_raw_byte() {
    let (job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let mut ledger = ledger();
    let receipt = ledger.stage(7, vec![prepared]).unwrap();
    complete(&mut ledger, &receipt, &payload);
    for fault in 0..8 {
        let mut raw_fifo = fifo;
        let mut slot = history.history_index;
        let mut raw = entry(7, history.nonce2);
        match fault {
            0 => raw_fifo[0] |= 0x40,
            1 => slot ^= 1,
            2 => raw[1] ^= 1, // Same low byte must not alias another full job word.
            3 => raw_fifo[0] ^= 1,
            4 => raw[12] = 1, // Out-of-domain four-byte nonce2, never truncate.
            5 => raw_fifo[2] |= 1 << 8,
            6 => raw_fifo[0] = 0,
            7 => slot = 0x8000,
            _ => unreachable!(),
        }
        let observed = ledger
            .observe_return(raw_fifo, slot, &raw, job.work_generation)
            .unwrap();
        let retained = ledger.observation(&observed).unwrap();
        assert!(retained.resolution.is_err(), "fault {fault}");
        assert_eq!(retained.raw_fifo, raw_fifo);
        assert_eq!(retained.history.raw, raw);
        assert_eq!(retained.captured_slot, slot);
    }
    assert!(ledger.seen.is_empty());
}

#[test]
fn opaque_history_fields_cannot_replace_the_fifo_version() {
    let (job, history, fifo, header, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let mut ledger = ledger();
    let published = ledger.stage(7, vec![prepared]).unwrap();
    complete(&mut ledger, &published, &payload);
    let mut raw = entry(7, history.nonce2);
    raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let observed = ledger
        .observe_return(fifo, history.history_index, &raw, job.work_generation)
        .unwrap();
    let retained = ledger.observation(&observed).unwrap();
    assert_eq!(retained.history.raw, raw);
    assert_eq!(retained.resolution.as_ref().unwrap().header.header, header);
}

#[test]
fn broadcast_chains_share_one_global_slot_and_keep_duplicate_custody_separate() {
    let (job, history, fifo, header, _) = fixture(0);
    let first = prepare(&job, &history);
    let payload = first.payload().bytes().to_vec();
    let second = PreparedJob::from_pool_job(&job, 0, history.history_index).unwrap();
    let mut ledger = ledger();
    let published = ledger.stage(7, vec![first, second]).unwrap();
    ledger
        .complete_for_replay(&published, 7, &[3, 0], &payload)
        .unwrap();
    let raw = entry(7, history.nonce2);
    for (chain, duplicate) in [(3, false), (0, false), (3, true)] {
        let mut raw_fifo = fifo;
        raw_fifo[0] = (raw_fifo[0] & !15) | chain;
        let receipt = ledger
            .observe_return(raw_fifo, history.history_index, &raw, job.work_generation)
            .unwrap();
        let observed = ledger
            .observation(&receipt)
            .unwrap()
            .resolution
            .as_ref()
            .unwrap();
        assert_eq!(observed.header.header, header);
        assert_eq!(observed.duplicate, duplicate);
    }
    assert_eq!(ledger.returns.len(), 3);
    let mut different = history.clone();
    different.nonce2 ^= 1;
    let receipt = ledger
        .observe_return(
            fifo,
            history.history_index,
            &entry(7, different.nonce2),
            job.work_generation,
        )
        .unwrap();
    assert!(
        !ledger
            .observation(&receipt)
            .unwrap()
            .resolution
            .as_ref()
            .unwrap()
            .duplicate
    );
}

#[test]
fn inconsistent_broadcasts_fail_atomically_before_reserving_a_slot() {
    let (job, history, _, _, _) = fixture(0);
    for fault in 0..4 {
        let mut ledger = ledger();
        let first = prepare(&job, &history);
        let mut changed_job = job.clone();
        if fault == 0 {
            changed_job.share_target[31] ^= 1;
        }
        if fault == 1 {
            changed_job.version_mask = 1 << 13;
        }
        if fault == 2 {
            changed_job.work_generation.job += 1;
        }
        let second = PreparedJob::from_pool_job(
            &changed_job,
            if fault == 3 { 3 } else { 0 },
            history.history_index,
        )
        .unwrap();
        assert_eq!(
            ledger.stage(7, vec![first, second]).unwrap_err(),
            if fault == 3 {
                ReplayError::DuplicateChain
            } else {
                ReplayError::ContextMismatch
            }
        );
        assert!(ledger.publications.is_empty());
        assert!(ledger.slots.is_empty());
        assert_eq!(ledger.retained_payload_bytes, 0);
    }
    assert_eq!(
        ledger().stage(7, vec![]).unwrap_err(),
        ReplayError::EmptyPublication
    );
}

#[test]
fn out_of_order_returns_and_reused_pool_job_names_keep_distinct_publications() {
    let mut ledger = ledger();
    let mut returns = Vec::new();
    for index in 0..2 {
        let (mut job, mut history, mut fifo, header, _) = fixture(index);
        job.job_id = "reused-pool-name".into();
        history.job_id = job.job_id.clone();
        history.history_index += index as u16;
        fifo[0] = (fifo[0] & 0xffff) | ((u32::from(history.history_index) | 0x8000) << 16);
        let prepared = prepare(&job, &history);
        let payload = prepared.payload().bytes().to_vec();
        let published = ledger.stage(7, vec![prepared]).unwrap();
        complete(&mut ledger, &published, &payload);
        returns.push((
            fifo,
            history.history_index,
            entry(7, history.nonce2),
            job.work_generation,
            header,
        ));
    }
    for index in [1, 0] {
        let (fifo, slot, raw, generation, header) = returns[index];
        let receipt = ledger.observe_return(fifo, slot, &raw, generation).unwrap();
        let observed = ledger
            .observation(&receipt)
            .unwrap()
            .resolution
            .as_ref()
            .unwrap();
        assert_eq!(observed.publication_sequence, index as u64 + 1);
        assert_eq!(observed.header.header, header);
    }
}

#[test]
fn bounded_capacity_never_evicts_payloads_raw_returns_or_acknowledged_slots() {
    let (job, history, fifo, _, _) = fixture(0);
    let prepared = prepare(&job, &history);
    let payload = prepared.payload().bytes().to_vec();
    let mut small = OfflinePublicationLedger::new_isolated_capture(ReplayLimits {
        publications: 1,
        returns: 2,
        ..limits()
    })
    .unwrap();
    let published = small.stage(7, vec![prepared]).unwrap();
    complete(&mut small, &published, &payload);
    let raw = entry(7, history.nonce2);
    let first = small
        .observe_return(fifo, history.history_index, &raw, job.work_generation)
        .unwrap();
    small
        .observe_return(fifo, history.history_index, &raw, job.work_generation)
        .unwrap();
    small.acknowledge(&first).unwrap();
    assert_eq!(
        small
            .observe_return(fifo, history.history_index, &raw, job.work_generation)
            .unwrap_err(),
        ReplayError::ReturnCapacity
    );
    assert_eq!(small.returns.len(), 2);
    assert_eq!(small.observation(&first).unwrap().history.raw, raw);
    let next = PreparedJob::from_pool_job(&job, 3, history.history_index + 1).unwrap();
    assert_eq!(
        small.stage(7, vec![next]).unwrap_err(),
        ReplayError::PublicationCapacity
    );
    let mut no_bytes = OfflinePublicationLedger::new_isolated_capture(ReplayLimits {
        retained_payload_bytes: payload.len() - 1,
        ..limits()
    })
    .unwrap();
    assert_eq!(
        no_bytes
            .stage(7, vec![prepare(&job, &history)])
            .unwrap_err(),
        ReplayError::PayloadCapacity
    );
    assert!(no_bytes.publications.is_empty());
    assert!(no_bytes.slots.is_empty());
    assert!(matches!(
        OfflinePublicationLedger::new_isolated_capture(ReplayLimits {
            returns: 0,
            ..limits()
        }),
        Err(ReplayError::InvalidLimits)
    ));
}
