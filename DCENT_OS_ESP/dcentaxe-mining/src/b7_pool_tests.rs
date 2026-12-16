// Included by dispatcher::tests so the scenarios run the actual event handlers.
#[test]
fn namespace_survives_64_disconnect_cycles() {
    let (mut dispatcher, tx, _) = make_single_pool_dispatcher();
    let mut issued = std::collections::HashSet::new();
    for i in 0..65 {
        tx.send(StratumEvent::Disconnected).unwrap();
        tx.send(StratumEvent::ExtranonceChanged {
            extranonce1: format!("{i:04x}"),
            extranonce2_size: 1,
        })
        .unwrap();
        tx.send(StratumEvent::Reconnected).unwrap();
        let mut job = make_stratum_job("reused-id", false);
        job.prev_hash = format!("{i:064x}");
        tx.send(StratumEvent::NewJob(job)).unwrap();
        dispatcher.drain_events();
        let (work, _) = dispatcher
            .generate_next_work()
            .expect("new tip must progress");
        assert!(issued.insert((work.prev_block_hash, work.merkle_root)));
    }
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "0000".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    let mut retired = make_stratum_job("renamed", true);
    retired.prev_hash = format!("{:064x}", 0);
    tx.send(StratumEvent::NewJob(retired)).unwrap();
    dispatcher.drain_events();
    assert!(dispatcher.generate_next_work().is_none());
}

#[test]
fn one_byte_extranonce_resumes_after_clean_jobs() {
    let (mut dispatcher, tx, _) = make_single_pool_dispatcher();
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    tx.send(StratumEvent::Reconnected).unwrap();
    let mut job = make_stratum_job("base", false);
    tx.send(StratumEvent::NewJob(job.clone())).unwrap();
    dispatcher.drain_events();
    for n in 0..=255 {
        assert_eq!(
            dispatcher.generate_next_work().unwrap().0.extranonce2,
            format!("{n:02x}")
        );
    }
    job.job_id = "renamed".into();
    job.clean_jobs = true;
    tx.send(StratumEvent::NewJob(job.clone())).unwrap();
    dispatcher.drain_events();
    assert!(dispatcher.generate_next_work().is_none());
    job.prev_hash = "ef".repeat(32);
    job.clean_jobs = false;
    tx.send(StratumEvent::NewJob(job)).unwrap();
    dispatcher.drain_events();
    assert_eq!(dispatcher.generate_next_work().unwrap().0.extranonce2, "00");
}

#[test]
fn fixed_coinbase_changes_resume_work_without_reusing_a_retired_header() {
    let (mut dispatcher, tx, _) = make_single_pool_dispatcher();
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    tx.send(StratumEvent::Reconnected).unwrap();
    let mut original = make_stratum_job("initial", false);
    original.coinbase1 = "0102".into();
    original.coinbase2 = "fe".into();
    tx.send(StratumEvent::NewJob(original.clone())).unwrap();
    dispatcher.drain_events();
    let mut roots = std::collections::HashSet::new();
    for _ in 0..256 {
        assert!(roots.insert(dispatcher.generate_next_work().unwrap().0.merkle_root));
    }
    assert!(dispatcher.generate_next_work().is_none());

    let mut changed = original.clone();
    changed.job_id = "same-tip".into();
    changed.coinbase1 = "0103".into();
    tx.send(StratumEvent::NewJob(changed)).unwrap();
    dispatcher.drain_events();
    let fresh = dispatcher.generate_next_work().unwrap().0;
    assert_eq!(fresh.extranonce2, "00");
    assert!(roots.insert(fresh.merkle_root));

    // Different split, same complete historical transaction at nonce2=00:
    // 01 | 02aa | 00 | fe. A subscribe or renamed notify cannot revive it.
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "02aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    original.job_id = "different-split".into();
    original.coinbase1 = "01".into();
    original.clean_jobs = true;
    tx.send(StratumEvent::NewJob(original)).unwrap();
    dispatcher.drain_events();
    assert!(dispatcher.generate_next_work().is_none());
}

#[test]
fn a_changed_subscription_cannot_reissue_live_work_by_moving_the_splice() {
    let (mut dispatcher, tx, _) = make_single_pool_dispatcher();
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    tx.send(StratumEvent::Reconnected).unwrap();
    let mut job = make_stratum_job("before", false);
    job.coinbase1 = "0102".into();
    job.coinbase2 = "fe".into();
    tx.send(StratumEvent::NewJob(job.clone())).unwrap();
    dispatcher.drain_events();
    let issued = dispatcher.generate_next_work().unwrap().0;
    assert_eq!(issued.coinbase, [0x01, 0x02, 0xaa, 0x00, 0xfe]);
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "02aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    job.job_id = "after".into();
    job.coinbase1 = "01".into();
    tx.send(StratumEvent::NewJob(job)).unwrap();
    dispatcher.drain_events();
    assert!(dispatcher.generate_next_work().is_none());
}

#[test]
fn replaced_notification_does_not_consume_an_extranonce_or_bind_a_splice() {
    let (mut dispatcher, tx, _) = make_single_pool_dispatcher();
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    tx.send(StratumEvent::Reconnected).unwrap();
    let mut job = make_stratum_job("never-issued", false);
    job.coinbase1 = "0102".into();
    job.coinbase2 = "fe".into();
    tx.send(StratumEvent::NewJob(job.clone())).unwrap();
    dispatcher.drain_events();
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "02aa".into(),
        extranonce2_size: 1,
    })
    .unwrap();
    job.coinbase1 = "01".into();
    job.job_id = "actual".into();
    tx.send(StratumEvent::NewJob(job)).unwrap();
    dispatcher.drain_events();
    let issued = dispatcher.generate_next_work().unwrap().0;
    assert_eq!(issued.extranonce2, "00");
    assert_eq!(issued.coinbase, [0x01, 0x02, 0xaa, 0x00, 0xfe]);
}

#[test]
fn production_bitcoin_pool_target_uses_bdiff() {
    let (mut dispatcher, tx, _) = make_single_pool_dispatcher();
    dispatcher.use_bitcoin_pool_targets();
    tx.send(StratumEvent::ExtranonceChanged {
        extranonce1: "abcd".into(),
        extranonce2_size: 4,
    })
    .unwrap();
    tx.send(StratumEvent::Reconnected).unwrap();
    for d in [1.0, 2.0, 683.515] {
        tx.send(StratumEvent::DifficultyChanged(d)).unwrap();
        tx.send(StratumEvent::NewJob(make_stratum_job("target", true)))
            .unwrap();
        dispatcher.drain_events();
        let work = dispatcher.generate_next_work().unwrap().0;
        assert_eq!(work.share_target, dcentaxe_stratum::bdiff::target(d));
        assert_ne!(
            work.share_target,
            dcentaxe_stratum::work::difficulty_to_target(d)
        );
    }
}

#[test]
fn version_submit_fields_reconstruct_the_hashed_header() {
    let (mut dispatcher, _, _) = make_single_pool_dispatcher();
    #[cfg(feature = "asic-avalon")]
    {
        dispatcher.config = DispatcherConfig::for_avalon(300.0, 12);
    }
    #[cfg(not(feature = "asic-avalon"))]
    {
        dispatcher.config = DispatcherConfig::for_bm1366(425.0, 1);
    }
    let mut item = make_test_item("negotiated", 0, 0, 0);
    item.work.version = 0x2000_6000;
    item.work.version_mask = 0x6000;
    let policy = dcentaxe_stratum::submit_version::JobVersion {
        base: item.work.version,
        mask: item.work.version_mask,
        legacy_xor: false,
    };
    for bits in [0, 0x2000, 0x4000, 0x6000] {
        #[cfg(feature = "asic-avalon")]
        let reported = 0x2000_0000 | bits;
        #[cfg(not(feature = "asic-avalon"))]
        let reported = bits;
        let actual = dispatcher.actual_version_for(&item, reported);
        let absolute = policy.field(actual).unwrap().unwrap();
        let value = u32::from_str_radix(&absolute, 16).unwrap();
        assert_eq!(actual, (policy.base & !policy.mask) | value);
        let legacy = dcentaxe_stratum::submit_version::JobVersion {
            legacy_xor: true,
            ..policy
        };
        let delta = legacy
            .field(actual)
            .unwrap()
            .map(|v| u32::from_str_radix(&v, 16).unwrap())
            .unwrap_or(0);
        assert_eq!(actual, policy.base ^ delta);
    }
}

#[test]
fn exhausted_primary_does_not_stop_secondary_or_revive_retired_work() {
    let (mut dispatcher, primary, backup, _, _) = make_split_dispatcher(50, 50);
    for (tx, size, tag) in [(&primary, 1, "11"), (&backup, 4, "22")] {
        tx.send(StratumEvent::ExtranonceChanged {
            extranonce1: tag.into(),
            extranonce2_size: size,
        })
        .unwrap();
        tx.send(StratumEvent::Reconnected).unwrap();
        let mut job = make_stratum_job("same-id", true);
        job.prev_hash = tag.repeat(32);
        tx.send(StratumEvent::NewJob(job)).unwrap();
    }
    dispatcher.drain_events();
    let mut per_pool = [
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
    ];
    for _ in 0..550 {
        let (work, origin) = dispatcher
            .generate_next_work()
            .expect("secondary stays usable");
        // The fixture accepts the generated job as the normal TX path does.
        dispatcher.pools[usize::from(origin)].dispatched_count += 1;
        assert!(per_pool[usize::from(origin)].insert((work.prev_block_hash, work.merkle_root)));
    }
    assert_eq!(per_pool[0].len(), 256);
    assert_eq!(per_pool[1].len(), 294);
    for tip in ["11", "33"] {
        let mut job = make_stratum_job("renamed", true);
        job.prev_hash = tip.repeat(32);
        primary.send(StratumEvent::NewJob(job)).unwrap();
        dispatcher.drain_events();
        let (work, origin) = dispatcher.generate_next_work().unwrap();
        assert_eq!(origin, if tip == "11" { 1 } else { 0 });
        assert!(per_pool[usize::from(origin)].insert((work.prev_block_hash, work.merkle_root)));
    }
}
