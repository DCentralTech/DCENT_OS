//! Explicit legacy/SRI dialect and job activation journeys, without sockets.
#![cfg(feature = "sv2")]

use dcentrald_stratum::types::Sv2MiningDialect;
use dcentrald_stratum::v2::adapter::sv2_to_job_template;
use dcentrald_stratum::v2::channel::{ChannelState, Sv2Event, Sv2MiningChannel};
use dcentrald_stratum::v2::types::{
    MiningJobStart, NewExtendedMiningJob, NewMiningJob, SetNewPrevHash,
};
use dcentrald_stratum::WorkBuilder;

const SRI: Sv2MiningDialect = Sv2MiningDialect::SriMinNtime;
const LEGACY: Sv2MiningDialect = Sv2MiningDialect::LegacyBraiins;

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut result = vec![0, 0x80, kind];
    result.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    result.extend_from_slice(payload);
    result
}

fn job(channel: u32, id: u32, start: Option<u32>, extended: bool) -> Vec<u8> {
    let mut bytes = channel.to_le_bytes().to_vec();
    bytes.extend_from_slice(&id.to_le_bytes());
    bytes.push(u8::from(start.is_some()));
    if let Some(ntime) = start {
        bytes.extend_from_slice(&ntime.to_le_bytes());
    }
    bytes.extend_from_slice(&0x2000_0002u32.to_le_bytes());
    if extended {
        bytes.push(1); // version rolling allowed
        bytes.push(1); // one merkle branch
        bytes.extend(0..32);
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&[0xaa, 0xbb]);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.push(0xcc);
    } else {
        bytes.extend(0..32);
    }
    bytes
}

fn prev(channel: u32, id: u32, ntime: u32, salt: u8) -> Vec<u8> {
    let mut bytes = channel.to_le_bytes().to_vec();
    bytes.extend_from_slice(&id.to_le_bytes());
    bytes.extend((0u8..32).map(|b| b.wrapping_add(salt)));
    bytes.extend_from_slice(&ntime.to_le_bytes());
    bytes.extend_from_slice(&0x181b_c330u32.to_le_bytes());
    bytes
}

fn channel(dialect: Sv2MiningDialect, extended: bool) -> Sv2MiningChannel {
    let mut result = Sv2MiningChannel::new("offline.fixture", 100.0).with_mining_dialect(dialect);
    if extended {
        result.enable_work_selection();
    }
    result.state = ChannelState::Mining { channel_id: 7 };
    result
}

fn new_job(
    channel: &mut Sv2MiningChannel,
    id: u32,
    start: Option<u32>,
    extended: bool,
) -> Vec<Sv2Event> {
    channel.feed_data(&frame(
        if extended { 0x1f } else { 0x15 },
        &job(7, id, start, extended),
    ))
}

fn assert_job(events: &[Sv2Event], extended: bool, id: u32, time: u32, clean: bool, salt: u8) {
    assert_eq!(events.len(), 1, "expected one exact work event: {events:?}");
    let (actual_id, actual_time, actual_clean, actual_prev, version) = match &events[0] {
        Sv2Event::NewJob {
            job_id,
            ntime,
            clean_jobs,
            prev_hash,
            version,
            ..
        } if !extended => (*job_id, *ntime, *clean_jobs, *prev_hash, *version),
        Sv2Event::NewExtendedJob {
            job_id,
            ntime,
            clean_jobs,
            prev_hash,
            version,
            ..
        } if extended => (*job_id, *ntime, *clean_jobs, *prev_hash, *version),
        other => panic!("wrong event {other:?}"),
    };
    assert_eq!(
        (actual_id, actual_time, actual_clean, version),
        (id, time, clean, 0x2000_0002)
    );
    assert_eq!(
        actual_prev,
        std::array::from_fn(|i| (i as u8).wrapping_add(salt))
    );
}

#[test]
fn exact_primary_sri_serializer_golden_preserves_all_fields() {
    // Exact upstream CORRECTLY_SERIALIZED_MSG, not our frame builder:
    // sv2/parsers-sv2/src/lib.rs::new_mining_job_serialization.
    let bytes = hex::decode("008015310000010203040506070801090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30").unwrap();
    let (parsed, start) = NewMiningJob::from_bytes_with_dialect(&bytes[6..], SRI).unwrap();
    assert_eq!(start, MiningJobStart::MinNtime(202_050_057));
    assert_eq!(parsed.version, 269_422_093);
    assert!(!parsed.future_job);
    assert_eq!(
        hex::encode(parsed.merkle_root),
        "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"
    );
}

#[test]
fn identical_future_sri_and_active_legacy_bytes_require_explicit_selection() {
    let bytes = job(7, 11, None, false);
    let (legacy, legacy_start) = NewMiningJob::from_bytes_with_dialect(&bytes, LEGACY).unwrap();
    let (modern, modern_start) = NewMiningJob::from_bytes_with_dialect(&bytes, SRI).unwrap();
    assert_eq!(legacy_start, MiningJobStart::LegacyActive);
    assert_eq!(modern_start, MiningJobStart::Future);
    assert!(!legacy.future_job && modern.future_job);
    assert_eq!(legacy.version, modern.version);
    assert_eq!(legacy.merkle_root, modern.merkle_root);
    assert!(!NewMiningJob::from_bytes(&bytes).unwrap().future_job);
}

#[test]
fn modern_decoders_reject_every_truncation_invalid_option_and_trailing_byte() {
    for extended in [false, true] {
        for start in [None, Some(0x6655_4433)] {
            let bytes = job(7, 11, start, extended);
            let valid = |input: &[u8]| {
                if extended {
                    NewExtendedMiningJob::from_bytes_with_dialect(input, SRI).is_ok()
                } else {
                    NewMiningJob::from_bytes_with_dialect(input, SRI).is_ok()
                }
            };
            assert!(valid(&bytes));
            for length in 0..bytes.len() {
                assert!(
                    !valid(&bytes[..length]),
                    "extended={extended}, length={length}"
                );
            }
            for invalid in [2, 127, 255] {
                let mut malformed = bytes.clone();
                malformed[8] = invalid;
                assert!(!valid(&malformed));
            }
            let mut suffix = bytes.clone();
            suffix.push(0);
            assert!(!valid(&suffix));
        }
    }
}

#[test]
fn modern_extended_lengths_and_bool_padding_follow_wire_types() {
    let mut bytes = job(7, 11, Some(123), true);
    // The BOOL is bit zero; padding is deliberately ignored per SV2 §3.1.
    bytes[17] = 0xfe;
    assert!(
        !NewExtendedMiningJob::from_bytes_with_dialect(&bytes, SRI)
            .unwrap()
            .0
            .version_rolling_allowed
    );
    bytes[17] = 0xff;
    assert!(
        NewExtendedMiningJob::from_bytes_with_dialect(&bytes, SRI)
            .unwrap()
            .0
            .version_rolling_allowed
    );
    bytes[18] = 255; // incomplete branch sequence
    assert!(NewExtendedMiningJob::from_bytes_with_dialect(&bytes, SRI).is_err());
    // Full U16-sized coinbase halves remain legal; no guessed smaller limit.
    let mut largest = 7u32.to_le_bytes().to_vec();
    largest.extend_from_slice(&11u32.to_le_bytes());
    largest.push(0);
    largest.extend_from_slice(&2u32.to_le_bytes());
    largest.extend_from_slice(&[0, 0]);
    for byte in [0xaa, 0xbb] {
        largest.extend_from_slice(&u16::MAX.to_le_bytes());
        largest.extend(std::iter::repeat_n(byte, usize::from(u16::MAX)));
    }
    let (parsed, start) = NewExtendedMiningJob::from_bytes_with_dialect(&largest, SRI).unwrap();
    assert_eq!(start, MiningJobStart::Future);
    assert_eq!(
        (
            parsed.coinbase_tx_prefix.len(),
            parsed.coinbase_tx_suffix.len()
        ),
        (65_535, 65_535)
    );
}

#[test]
fn modern_positive_journeys_use_active_time_and_park_future_after_previous_hash() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        assert!(new_job(&mut owner, 42, None, extended).is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 42, 100, 3))),
            extended,
            42,
            100,
            true,
            3,
        );
        // Future zero is an ordinary opaque ID, never "latest job".
        assert!(new_job(&mut owner, 0, None, extended).is_empty());
        assert_job(
            &new_job(&mut owner, 77, Some(109), extended),
            extended,
            77,
            109,
            false,
            3,
        );
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 0, 200, 90))),
            extended,
            0,
            200,
            true,
            90,
        );
        assert!(new_job(&mut owner, 3, None, extended).is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 3, 300, 120))),
            extended,
            3,
            300,
            true,
            120,
        );
    }
}

#[test]
fn modern_active_without_context_or_below_time_floor_cannot_change_work() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        assert!(new_job(&mut owner, 99, Some(100), extended).is_empty());
        assert!(new_job(&mut owner, 42, None, extended).is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 42, 100, 3))),
            extended,
            42,
            100,
            true,
            3,
        );
        assert!(new_job(&mut owner, 40, Some(99), extended).is_empty());
        assert_job(
            &new_job(&mut owner, 41, Some(100), extended),
            extended,
            41,
            100,
            false,
            3,
        );
    }
}

#[test]
fn modern_new_tip_invalidates_every_other_queued_job_without_numeric_id_guessing() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        assert!(new_job(&mut owner, 1, None, extended).is_empty());
        assert!(new_job(&mut owner, 1000, None, extended).is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 1, 100, 3))),
            extended,
            1,
            100,
            true,
            3,
        );
        // Although its ID is larger, the other queued job was invalidated.
        let events = owner.feed_data(&frame(0x20, &prev(7, 1000, 200, 90)));
        assert!(matches!(
            events.as_slice(),
            [Sv2Event::WorkInvalidated { .. }, Sv2Event::Disconnected(_)]
        ));
        assert!(matches!(owner.state, ChannelState::Error(_)));
    }
}

#[test]
fn malformed_prev_hash_preserves_pending_job_in_both_dialects() {
    for dialect in [LEGACY, SRI] {
        for extended in [false, true] {
            let mut owner = channel(dialect, extended);
            let mut pending = job(7, 42, None, extended);
            pending[8] = u8::from(dialect == LEGACY); // legacy future flag / SRI absent min_ntime
            assert!(owner.feed_data(&frame(if extended { 0x1f } else { 0x15 }, &pending)).is_empty());
            let activation = prev(7, 42, 100, 3);
            assert!(owner.feed_data(&frame(0x20, &activation[..44])).is_empty());
            let mut trailing = activation.clone();
            trailing.push(0);
            assert!(owner.feed_data(&frame(0x20, &trailing)).is_empty());
            assert_job(&owner.feed_data(&frame(0x20, &activation)), extended, 42, 100, true, 3);
        }
    }
}

#[test]
fn modern_wrong_channel_and_malformed_activation_do_not_consume_pending_work() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        assert!(new_job(&mut owner, 42, None, extended).is_empty());
        assert!(owner
            .feed_data(&frame(0x20, &prev(8, 42, 100, 3)))
            .is_empty());
        let activation = prev(7, 42, 100, 3);
        assert!(owner.feed_data(&frame(0x20, &activation[..44])).is_empty());
        let mut trailing = activation.clone();
        trailing.push(0);
        assert!(owner.feed_data(&frame(0x20, &trailing)).is_empty());
        assert!(owner
            .feed_data(&frame(
                if extended { 0x1f } else { 0x15 },
                &job(8, 3, None, extended)
            ))
            .is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &activation)),
            extended,
            42,
            100,
            true,
            3,
        );
    }
}

#[test]
fn modern_reset_retains_selected_dialect_and_requires_fresh_activation() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        assert!(new_job(&mut owner, 42, None, extended).is_empty());
        owner.reset();
        assert_eq!(owner.mining_dialect(), SRI);
        owner.state = ChannelState::Mining { channel_id: 7 };
        assert!(new_job(&mut owner, 6, Some(100), extended).is_empty());
        assert!(new_job(&mut owner, 5, None, extended).is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 5, 100, 3))),
            extended,
            5,
            100,
            true,
            3,
        );
    }
    assert_eq!(
        Sv2MiningChannel::new("legacy.default", 1.0).mining_dialect(),
        LEGACY
    );
}

#[test]
fn modern_extended_group_jobs_require_the_actual_group_assignment() {
    let mut owner = channel(SRI, true);
    let future = frame(0x1f, &job(99, 42, None, true));
    assert!(owner.feed_data(&future).is_empty());
    let mut group = 99u32.to_le_bytes().to_vec();
    group.extend_from_slice(&1u16.to_le_bytes());
    group.extend_from_slice(&7u32.to_le_bytes());
    assert!(matches!(
        owner.feed_data(&frame(0x25, &group)).as_slice(),
        [Sv2Event::GroupChannelAssigned {
            group_channel_id: 99,
            ..
        }]
    ));
    assert!(owner.feed_data(&future).is_empty());
    assert_job(
        &owner.feed_data(&frame(0x20, &prev(99, 42, 100, 3))),
        true,
        42,
        100,
        true,
        3,
    );
    assert!(owner
        .feed_data(&frame(0x1f, &job(100, 6, Some(109), true)))
        .is_empty());
    assert_job(
        &owner.feed_data(&frame(0x1f, &job(99, 6, Some(109), true))),
        true,
        6,
        109,
        false,
        3,
    );
}

fn prefix_frame(prefix: &[u8]) -> Vec<u8> {
    let mut bytes = 7u32.to_le_bytes().to_vec();
    bytes.push(prefix.len() as u8);
    bytes.extend(prefix);
    frame(0x19, &bytes)
}

fn assigned_prefix(events: &[Sv2Event]) -> Option<&[u8]> {
    match events {
        [Sv2Event::NewExtendedJob {
            extranonce_prefix, ..
        }] => extranonce_prefix.as_deref(),
        other => panic!("expected one extended work event: {other:?}"),
    }
}

#[test]
fn modern_pending_extended_job_owns_its_receipt_time_prefix() {
    for captured in [&[][..], &[0xcc, 0xdd][..]] {
        let mut owner = channel(SRI, true);
        owner.feed_data(&prefix_frame(&[0xaa, 0xbb]));
        assert!(new_job(&mut owner, u32::MAX, None, true).is_empty());
        owner.feed_data(&prefix_frame(captured));
        assert!(new_job(&mut owner, 0, None, true).is_empty());
        owner.feed_data(&prefix_frame(&[0xff]));
        let events = owner.feed_data(&frame(0x20, &prev(7, 0, 100, 3)));
        assert_eq!(assigned_prefix(&events), Some(captured));
        assert_eq!(owner.channel_extranonce_prefix(), &[0xff]);
        // The other prefix context retires with its job at the same tip boundary.
        let events = owner.feed_data(&frame(0x20, &prev(7, u32::MAX, 200, 90)));
        assert!(matches!(
            events.as_slice(),
            [Sv2Event::WorkInvalidated { .. }, Sv2Event::Disconnected(_)]
        ));
    }
}

#[test]
fn modern_active_extended_events_keep_prefixes_through_coalesced_updates() {
    let mut owner = channel(SRI, true);
    owner.feed_data(&prefix_frame(&[0xaa, 0xbb]));
    new_job(&mut owner, 42, None, true);
    owner.feed_data(&frame(0x20, &prev(7, 42, 100, 3)));
    let mut batch = frame(0x1f, &job(7, 7, Some(109), true));
    batch.extend(prefix_frame(&[0xcc, 0xdd]));
    batch.extend(frame(0x1f, &job(7, 3, Some(110), true)));
    batch.extend(prefix_frame(&[]));
    let events = owner.feed_data(&batch);
    assert_eq!(events.len(), 4);
    assert_job(&events[..1], true, 7, 109, false, 3);
    assert_job(&events[2..3], true, 3, 110, false, 3);
    assert_eq!(assigned_prefix(&events[..1]), Some(&[0xaa, 0xbb][..]));
    assert_eq!(assigned_prefix(&events[2..3]), Some(&[0xcc, 0xdd][..]));
    assert!(owner.channel_extranonce_prefix().is_empty());
}

#[test]
fn legacy_extended_job_events_retain_current_prefix_lookup() {
    let mut owner = channel(LEGACY, true);
    owner.feed_data(&prefix_frame(&[0xaa, 0xbb]));
    let mut legacy_future = job(7, 42, Some(100), true);
    legacy_future.drain(9..13);
    assert!(owner.feed_data(&frame(0x1f, &legacy_future)).is_empty());
    owner.feed_data(&prefix_frame(&[0xcc, 0xdd]));
    let events = owner.feed_data(&frame(0x20, &prev(7, 42, 100, 3)));
    assert_eq!(assigned_prefix(&events), None);
    assert_eq!(owner.channel_extranonce_prefix(), &[0xcc, 0xdd]);
    assert_eq!(assigned_prefix(&new_job(&mut owner, 43, None, true)), None);
}

#[test]
fn modern_active_job_cannot_be_reactivated_as_a_future_job() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        assert!(new_job(&mut owner, 42, None, extended).is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 42, 100, 3))),
            extended,
            42,
            100,
            true,
            3,
        );
        assert_job(
            &new_job(&mut owner, 77, Some(109), extended),
            extended,
            77,
            109,
            false,
            3,
        );
        let events = owner.feed_data(&frame(0x20, &prev(7, 77, 200, 90)));
        assert!(matches!(
            events.as_slice(),
            [Sv2Event::WorkInvalidated { .. }, Sv2Event::Disconnected(_)]
        ));
    }
}

#[test]
fn modern_pending_bound_keeps_newest_opaque_job_instead_of_highest_id() {
    for extended in [false, true] {
        let mut owner = channel(SRI, extended);
        for id in (0..17).rev() {
            assert!(new_job(&mut owner, id, None, extended).is_empty());
        }
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 0, 100, 3))),
            extended,
            0,
            100,
            true,
            3,
        );
    }
}

#[test]
fn legacy_boolean_jobs_keep_prior_activation_and_time_behavior() {
    for extended in [false, true] {
        let mut owner = channel(LEGACY, extended);
        // Remove the four optional time bytes, retaining boolean=true.
        let mut legacy_future = job(7, 42, Some(100), extended);
        legacy_future.drain(9..13);
        assert!(owner
            .feed_data(&frame(if extended { 0x1f } else { 0x15 }, &legacy_future))
            .is_empty());
        assert_job(
            &owner.feed_data(&frame(0x20, &prev(7, 42, 100, 3))),
            extended,
            42,
            100,
            true,
            3,
        );
        let legacy_active = job(7, 43, None, extended);
        assert_job(
            &owner.feed_data(&frame(if extended { 0x1f } else { 0x15 }, &legacy_active)),
            extended,
            43,
            100,
            true,
            3,
        );
    }
}

#[test]
fn modern_activation_composes_with_published_header_byte_order_fix() {
    let header: [u8; 80] = hex::decode(concat!(
        "02000000b6ff0b1b1680a2862a30ca44d346d9e8910d334beb48ca0c0000000000000000",
        "9d10aa52ee949386ca9385695f04ede270dda20810decd12bc9b048aaab31471",
        "24d95a5430c31b18fe9f0864",
    ))
    .unwrap()
    .try_into()
    .unwrap();
    let mut owner = channel(SRI, false);
    let mut future = job(7, 42, None, false);
    future[9..13].copy_from_slice(&2u32.to_le_bytes());
    future[13..45].copy_from_slice(&header[36..68]);
    assert!(owner.feed_data(&frame(0x15, &future)).is_empty());
    let mut activation = prev(7, 42, 1_415_239_972, 0);
    activation[8..40].copy_from_slice(&header[4..36]);
    let events = owner.feed_data(&frame(0x20, &activation));
    let Sv2Event::NewJob {
        job_id,
        version,
        prev_hash,
        merkle_root,
        nbits,
        ntime,
        ..
    } = &events[0]
    else {
        panic!("missing work")
    };
    let template = sv2_to_job_template(
        &NewMiningJob {
            channel_id: 7,
            job_id: *job_id,
            future_job: false,
            version: *version,
            merkle_root: *merkle_root,
        },
        &SetNewPrevHash {
            channel_id: 7,
            job_id: *job_id,
            prev_hash: *prev_hash,
            min_ntime: *ntime,
            nbits: *nbits,
        },
        7,
        &[],
        0,
        [0xff; 32],
    );
    let work = WorkBuilder::new().next_work(&template).unwrap();
    assert_eq!(&work.prev_block_hash, &header[4..36]);
    assert_eq!(&work.merkle_root, &header[36..68]);
    assert_eq!(work.version, 2);
    assert_eq!(work.ntime, 1_415_239_972);
}
