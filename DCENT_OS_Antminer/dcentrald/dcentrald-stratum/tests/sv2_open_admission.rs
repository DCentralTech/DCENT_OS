//! Modern success responses are complete, owned and single use.
#![cfg(feature = "sv2")]

use dcentrald_stratum::types::Sv2MiningDialect;
use dcentrald_stratum::v2::channel::{ChannelState, Sv2Event, Sv2MiningChannel};

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, if matches!(kind, 0x15 | 0x20) { 0x80 } else { 0 }, kind];
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    bytes.extend_from_slice(payload);
    bytes
}

fn payload(extended: bool, request: u32, channel: u32, prefix: &[u8], group: u32) -> Vec<u8> {
    let mut bytes = request.to_le_bytes().to_vec();
    bytes.extend(channel.to_le_bytes());
    bytes.extend(0u8..32); // nonuniform wire U256
    if extended {
        bytes.extend(4u16.to_le_bytes());
    }
    bytes.push(prefix.len() as u8);
    bytes.extend(prefix);
    bytes.extend(group.to_le_bytes());
    bytes
}

fn success(extended: bool, request: u32) -> Vec<u8> {
    frame(
        if extended { 0x14 } else { 0x11 },
        &payload(extended, request, 7, &[0xaa, 0xbb], 99),
    )
}

fn owner(extended: bool, legacy: bool) -> Sv2MiningChannel {
    let mut channel = Sv2MiningChannel::new("offline.open", 500.0).with_mining_dialect(if legacy {
        Sv2MiningDialect::LegacyBraiins
    } else {
        Sv2MiningDialect::SriMinNtime
    });
    if extended {
        channel.enable_work_selection();
    }
    channel
}

fn opening(extended: bool) -> Sv2MiningChannel {
    let mut channel = owner(extended, false);
    let request = channel.make_open_channel();
    assert_eq!(&request[6..10], &1u32.to_le_bytes());
    channel
}

fn accepted(events: &[Sv2Event]) {
    match events {
        [Sv2Event::TargetChanged { share_target }, Sv2Event::DifficultyChanged(_)] => {
            assert_eq!(*share_target, std::array::from_fn(|i| 31 - i as u8))
        }
        other => panic!("complete owned success must publish its exact target: {other:?}"),
    }
}

fn rejected(channel: &Sv2MiningChannel, events: &[Sv2Event]) {
    assert!(
        matches!(events, [Sv2Event::Disconnected(reason)] if reason.contains("channel-open")),
        "{events:?}"
    );
    assert!(matches!(channel.state, ChannelState::Error(_)));
    assert!(!channel.is_mining());
}

#[test]
fn modern_complete_owned_success_commits_every_field_and_opaque_ids() {
    for extended in [false, true] {
        for (id, group) in [(0, u32::MAX), (u32::MAX, 0), (7, 99)] {
            for length in [0, 1, 32] {
                let prefix: Vec<u8> = (0..length).map(|i| i as u8).collect();
                let mut channel = opening(extended);
                accepted(&channel.feed_data(&frame(
                    if extended { 0x14 } else { 0x11 },
                    &payload(extended, 1, id, &prefix, group),
                )));
                assert_eq!(channel.channel_id(), Some(id));
                assert_eq!(channel.group_channel_id(), Some(group));
                assert_eq!(channel.channel_extranonce_prefix(), prefix);
                assert_eq!(
                    channel.channel_extranonce_size(),
                    if extended { 4 } else { 0 }
                );
            }
        }
    }
}

#[test]
fn modern_every_truncation_disconnects_without_partial_channel_assignment() {
    for extended in [false, true] {
        let valid = payload(extended, 1, 7, &[0xaa, 0xbb], 99);
        for length in 0..valid.len() {
            let mut channel = opening(extended);
            let events =
                channel.feed_data(&frame(if extended { 0x14 } else { 0x11 }, &valid[..length]));
            rejected(&channel, &events);
            assert!(channel.channel_extranonce_prefix().is_empty());
            assert_eq!(channel.channel_extranonce_size(), 0);
            assert_eq!(channel.group_channel_id(), None);
        }
    }
}

#[test]
fn modern_prefix_bound_and_exact_message_consumption_are_required() {
    for extended in [false, true] {
        for length in 33..=255 {
            let mut channel = opening(extended);
            let bytes = payload(extended, 1, 7, &vec![0xaa; length], 99);
            let events = channel.feed_data(&frame(if extended { 0x14 } else { 0x11 }, &bytes));
            rejected(&channel, &events);
        }
        let mut bytes = payload(extended, 1, 7, &[], 99);
        bytes.push(0);
        let mut channel = opening(extended);
        let events = channel.feed_data(&frame(if extended { 0x14 } else { 0x11 }, &bytes));
        rejected(&channel, &events);
    }
}

#[test]
fn modern_rollable_extranonce_size_must_fit_the_submit_field() {
    for prefix_len in [0, 1, 32] {
        for size in [0u16, 1, 31, 32, 33, 255, 256, u16::MAX] {
            let mut bytes = payload(true, 1, 7, &vec![0xaa; prefix_len], 99);
            bytes[40..42].copy_from_slice(&size.to_le_bytes());
            let mut channel = opening(true);
            let events = channel.feed_data(&frame(0x14, &bytes));
            if size <= 32 {
                accepted(&events);
                assert_eq!(channel.channel_extranonce_size(), size);
                assert_eq!(channel.channel_extranonce_prefix().len(), prefix_len);
                assert_eq!(
                    channel.fixed_custom_job_extranonce().unwrap().len(),
                    usize::from(size)
                );
            } else {
                rejected(&channel, &events);
                assert!(channel.channel_extranonce_prefix().is_empty());
                assert_eq!(channel.channel_extranonce_size(), 0);
                assert_eq!(channel.group_channel_id(), None);
                assert!(channel.feed_data(&success(true, 1)).is_empty());
            }
        }
    }
}

#[test]
fn legacy_extended_oversized_extranonce_admission_is_unchanged() {
    for size in [33u16, u16::MAX] {
        let mut bytes = payload(true, 77, 7, &[0xaa; 32], 99);
        bytes[40..42].copy_from_slice(&size.to_le_bytes());
        let mut channel = owner(true, true);
        accepted(&channel.feed_data(&frame(0x14, &bytes)));
        assert_eq!(channel.channel_extranonce_size(), size);
        assert_eq!(channel.channel_extranonce_prefix(), &[0xaa; 32]);
        assert!(channel.fixed_custom_job_extranonce().is_none());
    }
}

#[test]
fn modern_request_and_mode_are_bound_to_the_actual_sent_request() {
    for extended in [false, true] {
        for request in [0, 2, u32::MAX] {
            let mut channel = opening(extended);
            let events = channel.feed_data(&success(extended, request));
            rejected(&channel, &events);
        }
        let mut channel = opening(extended);
        let events = channel.feed_data(&success(!extended, 1));
        rejected(&channel, &events);
        let mut channel = opening(extended);
        channel.make_open_channel(); // request 2 supersedes the prior outstanding request
        accepted(&channel.feed_data(&success(extended, 2)));
    }
    let mut channel = opening(false);
    channel.enable_work_selection(); // desired future mode cannot rewrite request 1
    accepted(&channel.feed_data(&success(false, 1)));
    assert!(!channel.work_selection_enabled());
}

#[test]
fn modern_success_requires_both_opening_state_and_real_pending_request() {
    for extended in [false, true] {
        for state in [
            ChannelState::Disconnected,
            ChannelState::Handshaking,
            ChannelState::SettingUp,
            ChannelState::OpeningChannel,
            ChannelState::Mining { channel_id: 55 },
        ] {
            let mut channel = owner(extended, false);
            channel.state = state;
            let events = channel.feed_data(&success(extended, 1));
            rejected(&channel, &events);
        }
    }
}

#[test]
fn modern_success_is_single_use_and_invalid_response_does_not_commit_fields() {
    for extended in [false, true] {
        let mut channel = opening(extended);
        accepted(&channel.feed_data(&success(extended, 1)));
        let prefix = channel.channel_extranonce_prefix().to_vec();
        let size = channel.channel_extranonce_size();
        let group = channel.group_channel_id();
        let events = channel.feed_data(&success(extended, 1));
        rejected(&channel, &events);
        assert_eq!(channel.channel_extranonce_prefix(), prefix);
        assert_eq!(channel.channel_extranonce_size(), size);
        assert_eq!(channel.group_channel_id(), group);
        assert!(channel.feed_data(&success(extended, 1)).is_empty());
    }
}

#[test]
fn modern_failure_is_terminal_for_coalesced_and_later_frames_until_reset() {
    for extended in [false, true] {
        let mut channel = opening(extended);
        let mut bytes = frame(
            if extended { 0x14 } else { 0x11 },
            &payload(extended, 1, 7, &[], 99)[..8],
        );
        bytes.extend(success(extended, 1));
        bytes.extend(frame(0x01, &[2, 0, 0, 0, 0, 0]));
        let events = channel.feed_data(&bytes);
        rejected(&channel, &events);
        assert!(channel.feed_data(&success(extended, 1)).is_empty());
        channel.reset();
        channel.make_open_channel();
        accepted(&channel.feed_data(&success(extended, 1)));
    }
}

#[test]
fn modern_new_channel_clears_previous_channel_pending_work_and_sequence() {
    let mut channel = opening(false);
    accepted(&channel.feed_data(&success(false, 1)));
    let mut job = 7u32.to_le_bytes().to_vec();
    job.extend(42u32.to_le_bytes());
    job.push(0);
    job.extend(2u32.to_le_bytes());
    job.extend([0x55; 32]);
    assert!(channel.feed_data(&frame(0x15, &job)).is_empty());
    let mut previous = 7u32.to_le_bytes().to_vec();
    previous.extend(42u32.to_le_bytes());
    previous.extend(0u8..32);
    previous.extend(100u32.to_le_bytes());
    previous.extend(0x1d00ffffu32.to_le_bytes());
    assert!(matches!(
        channel.feed_data(&frame(0x20, &previous)).as_slice(),
        [Sv2Event::NewJob { .. }]
    ));
    job[4..8].copy_from_slice(&44u32.to_le_bytes());
    assert!(channel.feed_data(&frame(0x15, &job)).is_empty());
    assert_eq!(channel.pending_job_count(), 1);
    channel.make_submit_share(7, 42, 1, 100, 2).unwrap();
    assert_eq!(channel.sequence_number(), 1);
    channel.make_open_channel();
    accepted(&channel.feed_data(&success(false, 2)));
    assert_eq!(channel.pending_job_count(), 0);
    assert_eq!(channel.sequence_number(), 0);
    // An active job cannot borrow the previous channel's prevhash.
    let mut active = 7u32.to_le_bytes().to_vec();
    active.extend(43u32.to_le_bytes());
    active.push(1);
    active.extend(100u32.to_le_bytes());
    active.extend(2u32.to_le_bytes());
    active.extend([0x55; 32]);
    assert!(channel.feed_data(&frame(0x15, &active)).is_empty());
}

#[test]
fn legacy_short_unmatched_and_unsolicited_controls_keep_documented_behavior() {
    for extended in [false, true] {
        let mut channel = owner(extended, true);
        let bytes = payload(extended, 77, 7, &[], 99);
        assert!(channel
            .feed_data(&frame(if extended { 0x14 } else { 0x11 }, &bytes[..8]))
            .is_empty());
        assert_eq!(channel.channel_id(), Some(7));
        let mut channel = owner(extended, true);
        accepted(&channel.feed_data(&frame(if extended { 0x14 } else { 0x11 }, &bytes)));
        assert_eq!(channel.channel_id(), Some(7));
    }
}
