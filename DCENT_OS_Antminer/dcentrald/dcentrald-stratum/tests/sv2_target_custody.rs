//! Exact SV2 numeric targets across wire, channel and work boundaries.
#![cfg(feature = "sv2")]

use dcentrald_stratum::types::Sv2MiningDialect;
use dcentrald_stratum::v2::channel::{Sv2Event, Sv2MiningChannel};
use dcentrald_stratum::v2::difficulty_autotune::Sv2DifficultyState;
use dcentrald_stratum::v2::types::{OpenExtendedMiningChannel, OpenStandardMiningChannel};

// Published Bitcoin header hash minus one, independently derived with
// Python hashlib and integer arithmetic in retained BASELINE-ARITHMETIC.json.
const LOWER: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 9, 161, 27, 57, 114, 200, 229, 50, 254, 150, 77, 233, 55, 201, 224, 9,
    107, 67, 129, 78, 103, 175, 55, 39,
];

fn wire(mut target: [u8; 32]) -> [u8; 32] {
    target.reverse();
    target
}

fn frame(kind: u8, channel: bool, payload: &[u8]) -> Vec<u8> {
    let mut result = vec![0, if channel { 0x80 } else { 0 }, kind];
    result.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    result.extend_from_slice(payload);
    result
}

fn opened(
    extended: bool,
    dialect: Sv2MiningDialect,
    target: [u8; 32],
) -> (Sv2MiningChannel, Vec<Sv2Event>) {
    let mut owner = Sv2MiningChannel::new("offline.target", 500.0).with_mining_dialect(dialect);
    if extended {
        owner.enable_work_selection();
    }
    owner.make_open_channel();
    let mut payload = 1u32.to_le_bytes().to_vec();
    payload.extend(7u32.to_le_bytes());
    payload.extend(wire(target));
    if extended {
        payload.extend(4u16.to_le_bytes());
    }
    payload.push(0); // empty extranonce prefix
    payload.extend(99u32.to_le_bytes());
    let events = owner.feed_data(&frame(if extended { 0x14 } else { 0x11 }, false, &payload));
    assert_eq!(owner.channel_id(), Some(7));
    (owner, events)
}

fn set_target(channel: u32, target: [u8; 32]) -> Vec<u8> {
    let mut payload = channel.to_le_bytes().to_vec();
    payload.extend(wire(target));
    frame(0x21, true, &payload)
}

fn exact_target(events: &[Sv2Event]) -> ([u8; 32], f64) {
    match events {
        [Sv2Event::TargetChanged { share_target }, Sv2Event::DifficultyChanged(difficulty)] => {
            (*share_target, *difficulty)
        }
        other => panic!("target must precede observational difficulty: {other:?}"),
    }
}

#[test]
fn both_channel_opens_preserve_every_target_bit_in_both_job_dialects() {
    let nonuniform = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let mut one = [0; 32];
    one[31] = 1;
    for dialect in [
        Sv2MiningDialect::LegacyBraiins,
        Sv2MiningDialect::SriMinNtime,
    ] {
        for extended in [false, true] {
            for target in [[0; 32], one, [255; 32], LOWER, nonuniform] {
                let (_, events) = opened(extended, dialect, target);
                assert_eq!(exact_target(&events).0, target);
            }
        }
    }
}

#[test]
fn set_target_preserves_nonuniform_channel_and_assigned_group_thresholds() {
    for extended in [false, true] {
        let (mut owner, _) = opened(extended, Sv2MiningDialect::SriMinNtime, [255; 32]);
        assert_eq!(
            exact_target(&owner.feed_data(&set_target(7, LOWER))).0,
            LOWER
        );
        let mut upper = LOWER;
        upper[31] += 2;
        assert_eq!(
            exact_target(&owner.feed_data(&set_target(99, upper))).0,
            upper
        );
        assert!(owner.feed_data(&set_target(100, [255; 32])).is_empty());
    }
}

#[test]
fn same_float_difficulty_does_not_collapse_distinct_exact_targets() {
    let (mut owner, _) = opened(false, Sv2MiningDialect::SriMinNtime, LOWER);
    let mut upper = LOWER;
    upper[31] += 2;
    let mut frames = set_target(7, LOWER);
    frames.extend(set_target(7, upper));
    let events = owner.feed_data(&frames);
    assert_eq!(events.len(), 4);
    let (a, da) = exact_target(&events[..2]);
    let (b, db) = exact_target(&events[2..]);
    assert_eq!(
        da.to_bits(),
        db.to_bits(),
        "these actual thresholds differ below f64 precision"
    );
    assert_eq!(a, LOWER);
    assert_eq!(b, upper);
    assert_ne!(a, b);
}

#[test]
fn truncated_target_frames_never_emit_a_replacement_threshold() {
    let (mut owner, _) = opened(false, Sv2MiningDialect::SriMinNtime, LOWER);
    let mut payload = 7u32.to_le_bytes().to_vec();
    payload.extend(wire(LOWER));
    for length in 0..36 {
        assert!(owner
            .feed_data(&frame(0x21, true, &payload[..length]))
            .is_empty());
    }
    assert_eq!(
        exact_target(&owner.feed_data(&set_target(7, LOWER))).0,
        LOWER
    );
}

#[test]
fn standalone_wire_target_state_uses_same_numeric_byte_order_without_roundtrip() {
    let mut state = Sv2DifficultyState::new();
    let mut payload = 7u32.to_le_bytes().to_vec();
    payload.extend(wire(LOWER));
    let update = state.apply_set_target_payload(&payload).unwrap();
    assert_eq!(update.share_target, LOWER);
    assert_eq!(state.share_target(), LOWER);
    let before = state.clone();
    assert!(state.apply_set_target_payload(&payload[..35]).is_err());
    assert_eq!(state, before);
}

#[test]
fn both_outbound_open_types_encode_internal_numeric_target_as_wire_u256() {
    let standard = OpenStandardMiningChannel {
        request_id: 1,
        user_identity: "worker".into(),
        nominal_hash_rate: 500.0,
        max_target: LOWER,
    }
    .to_bytes();
    let extended = OpenExtendedMiningChannel {
        request_id: 1,
        user_identity: "worker".into(),
        nominal_hash_rate: 500.0,
        max_target: LOWER,
        min_extranonce_size: 4,
    }
    .to_bytes();
    let offset = 4 + 1 + "worker".len() + 4;
    assert_eq!(&standard[offset..offset + 32], wire(LOWER));
    assert_eq!(&extended[offset..offset + 32], wire(LOWER));
}
