#[path = "../src/serial_mining/cv1835_enumeration.rs"]
mod cv1835_enumeration;

use cv1835_enumeration::{
    verify_assigned_responses, EnumerationError as E, ReceiveWindow, Response,
};
use dcentrald_asic::serial_chip_address::SerialChipAddressResponseError as FrameError;
use dcentrald_common::{s19k_bm1366_uart_rx as fixture, AsicProtocolIdentity};
use std::num::NonZeroU64;

const J: &str = "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5";
const PLUS: &str = "269e131528c342f93dd44989ec9b2fe4ad3b4cf2af3935067179b867c9d8b5f8";
const K: &str = "46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c";
const XP: &str = "caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2";
const JXP: &str = "5e27809fabb9a687d1da4c53132d0dd017f63e8b29e822c834f3b24b851a5427";
const K_TARGET: &str = "cv1835-s19kpro-nopic-bhb56902";
const K_SELECTOR: &str = "BHB56902";

fn window() -> ReceiveWindow {
    ReceiveWindow {
        slot: 1,
        epoch: NonZeroU64::new(42).unwrap(),
    }
}

// Constructed register replies, never a hardware trace. The fixture encoder in
// dcentrald-common is separate from the dcentrald-asic production parser.
fn frame(id: u16, address: u8) -> [u8; 11] {
    let mut f = fixture::bm1366_chip_address_uart(address);
    f[2..4].copy_from_slice(&id.to_be_bytes());
    f[4] = if id == 0x1362 { 3 } else { 0 };
    f[10] = fixture::command_response_crc5(&f[2..10]);
    f
}

fn transcript(id: u16, count: u8) -> Vec<[u8; 11]> {
    (0..count).rev().map(|i| frame(id, i * 2)).collect()
}

fn records(frames: &[[u8; 11]]) -> Vec<Response<'_>> {
    frames
        .iter()
        .map(|f| Response {
            window: window(),
            wire: f,
        })
        .collect()
}

fn verify_k(frames: &[[u8; 11]]) -> Result<(), E> {
    verify_assigned_responses(K_TARGET, K, K_SELECTOR, window(), &records(frames)).map(|_| ())
}

#[test]
fn every_trial_selector_requires_its_exact_assigned_population() {
    for (family, parent, selectors, id, count) in [
        (
            "cv1835-s19jpro",
            J,
            &["BHB42601", "BHB42621", "BHB42641"][..],
            0x1362,
            126,
        ),
        (
            "cv1835-s19jpro-nopic",
            J,
            &["BHB42603", "BHB42631", "BHB42651"][..],
            0x1362,
            126,
        ),
        (
            "cv1835-s19jpro-plus-nopic",
            PLUS,
            &["BHB42612"][..],
            0x1362,
            120,
        ),
        (
            "cv1835-s19kpro-nopic",
            K,
            &["BHB56902", "BHB56903", "BHB56907"][..],
            0x1366,
            77,
        ),
        ("cv1835-s19xp", XP, &["BHB56801"][..], 0x1366, 110),
        ("cv1835-s19jxp", JXP, &["BHB56804"][..], 0x1366, 110),
    ] {
        let frames = transcript(id, count);
        let rows = records(&frames);
        for &selector in selectors {
            let target = format!("{family}-{}", selector.to_ascii_lowercase());
            let verified =
                verify_assigned_responses(&target, parent, selector, window(), &rows).unwrap();
            assert_eq!(verified.target(), target);
            assert_eq!(verified.window(), window());
            assert_eq!(
                verified.protocol().chip(),
                AsicProtocolIdentity::from_chip_id(id).unwrap()
            );
            assert_eq!((verified.population(), verified.spacing()), (count, 2));
        }
    }
}

#[test]
fn missing_duplicate_out_of_set_and_foreign_responders_fail() {
    let mut frames = transcript(0x1366, 77);
    assert_eq!(
        verify_k(&frames[..76]),
        Err(E::Population {
            expected: 77,
            received: 76
        })
    );
    frames.push(frame(0x1366, 0));
    assert_eq!(
        verify_k(&frames),
        Err(E::Population {
            expected: 77,
            received: 78
        })
    );
    frames.pop();
    frames[0] = frames[1];
    assert_eq!(verify_k(&frames), Err(E::DuplicateAddress(150)));
    for address in [1, 3, 154, 254] {
        frames[0] = frame(0x1366, address);
        assert_eq!(verify_k(&frames), Err(E::UnexpectedAddress(address)));
    }
    frames[0] = frame(0x1362, 152);
    assert_eq!(verify_k(&frames), Err(E::WrongChip));
}

#[test]
fn malformed_wire_and_command_integrity_fail_even_with_a_full_count() {
    let mut frames = transcript(0x1366, 77);
    let expected = frames[0];
    for (index, mask, rechecksum, error) in [
        (0, 1, false, E::Preamble),
        (
            4,
            3,
            true,
            E::Response(FrameError::CoreCountEncoding {
                identity: AsicProtocolIdentity::Bm1366,
                expected: 0,
                observed: 3,
            }),
        ),
        (
            6,
            2,
            true,
            E::Response(FrameError::AddressMismatch {
                value_address: 152,
                responder_address: 154,
            }),
        ),
        (
            7,
            1,
            true,
            E::Response(FrameError::RegisterAddress { observed: 1 }),
        ),
        (
            8,
            1,
            true,
            E::Response(FrameError::ReservedBytes { observed: [1, 0] }),
        ),
        (
            10,
            1,
            false,
            E::Response(FrameError::CrcMismatch {
                expected: expected[10],
                observed: expected[10] ^ 1,
            }),
        ),
        (
            10,
            0x80,
            false,
            E::Response(FrameError::JobResponseTrailer {
                trailer: expected[10] | 0x80,
            }),
        ),
        (
            10,
            0x20,
            false,
            E::Response(FrameError::UnsupportedTrailerFlags {
                trailer: expected[10] | 0x20,
            }),
        ),
    ] {
        frames[0] = expected;
        frames[0][index] ^= mask;
        if rechecksum {
            frames[0][10] = fixture::command_response_crc5(&frames[0][2..10]);
        }
        assert_eq!(verify_k(&frames), Err(error));
    }
    let mut rows = records(&frames);
    rows[0].wire = &expected[..10];
    assert_eq!(
        verify_assigned_responses(K_TARGET, K, K_SELECTOR, window(), &rows),
        Err(E::Response(FrameError::Length { observed: 8 }))
    );
}

#[test]
fn crossed_identity_slot_and_epoch_cannot_complete_a_window() {
    let frames = transcript(0x1366, 77);
    let mut rows = records(&frames);
    for (target, parent, selector) in [
        (K_TARGET, XP, K_SELECTOR),
        (K_TARGET, K, "BHB56903"),
        ("cv1835-s19kpro-nopic", K, K_SELECTOR),
        ("cv1835-s19kpro-nopic-BHB56902", K, K_SELECTOR),
        ("cv1835-s19kpro-nopic-bhb56902-dash", K, K_SELECTOR),
        ("cv1835-s19xp-bhb56802", XP, "BHB56802"),
        ("cv1835-s19jpro-bhb42603", J, "BHB42603"),
    ] {
        assert_eq!(
            verify_assigned_responses(target, parent, selector, window(), &rows),
            Err(E::UnknownProduct)
        );
    }
    assert_eq!(
        verify_assigned_responses(
            K_TARGET,
            K,
            K_SELECTOR,
            ReceiveWindow {
                slot: 4,
                ..window()
            },
            &rows
        ),
        Err(E::InvalidSlot)
    );
    rows[72].window.slot = 0;
    assert_eq!(
        verify_assigned_responses(K_TARGET, K, K_SELECTOR, window(), &rows),
        Err(E::WrongWindow)
    );
    rows[72].window = ReceiveWindow {
        epoch: NonZeroU64::new(41).unwrap(),
        ..window()
    };
    assert_eq!(
        verify_assigned_responses(K_TARGET, K, K_SELECTOR, window(), &rows),
        Err(E::WrongWindow)
    );
}

const T21: cv1835_enumeration::ComponentIdentity<'static> = cv1835_enumeration::ComponentIdentity {
    target: "cv1835-t21",
    controller: "CVCtrl_BHB6870X",
    selector: "BHB68701",
    parent: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
    member: "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
};
const H6: cv1835_enumeration::ComponentIdentity<'static> = cv1835_enumeration::ComponentIdentity {
    target: "cv1835-s21plus-hydro",
    controller: "CVCtrl_H6HB70701",
    selector: "H6HB70701",
    parent: "9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e",
    member: "de227bebfb81974d26dc6e111674b143b0e1eb0f114389a3282d458b4d47769e",
};

#[test]
fn t21_and_h6_require_their_own_population_and_geometry() {
    use cv1835_enumeration::{verify_component_population, ComponentIdentity};
    let t21 = transcript(0x1368, 108);
    let hydro: Vec<_> = (0..95).rev().map(|i| frame(0x1370, i)).collect();
    for selector in ["BHB68701", "BHB68703", "BHB68705"] {
        verify_component_population(
            ComponentIdentity { selector, ..T21 },
            window(),
            &records(&t21),
        )
        .unwrap();
    }
    verify_component_population(H6, window(), &records(&hydro)).unwrap();
    assert_eq!(
        verify_component_population(H6, window(), &records(&t21)),
        Err(E::Population {
            expected: 95,
            received: 108
        })
    );
    assert_eq!(
        verify_component_population(H6, window(), &records(&t21[..95])),
        Err(E::WrongChip)
    );
    let wrong_spacing = transcript(0x1370, 95);
    assert_eq!(
        verify_component_population(H6, window(), &records(&wrong_spacing)),
        Err(E::UnexpectedAddress(188))
    );
    let mut mixed_epoch = records(&hydro);
    mixed_epoch[0].window.epoch = NonZeroU64::new(43).unwrap();
    assert_eq!(
        verify_component_population(H6, window(), &mixed_epoch),
        Err(E::WrongWindow)
    );
}

#[test]
fn crossed_m2_components_and_unjoined_descriptors_never_admit_a_population() {
    use cv1835_enumeration::{verify_component_population, ComponentIdentity};
    let frames = transcript(0x1368, 108);
    for crossed in [
        ComponentIdentity {
            parent: H6.parent,
            ..T21
        },
        ComponentIdentity {
            member: H6.member,
            ..T21
        },
        ComponentIdentity {
            controller: H6.controller,
            ..T21
        },
        ComponentIdentity {
            target: H6.target,
            ..T21
        },
        ComponentIdentity {
            selector: "BHB68707",
            ..T21
        },
        ComponentIdentity {
            selector: "BHB68709",
            ..T21
        },
        ComponentIdentity {
            parent: "b7ece471d71f225965db94721a95a4e3c09ef1eed50c637e30639e7e3bf08719",
            ..H6
        },
    ] {
        assert_eq!(
            verify_component_population(crossed, window(), &records(&frames)),
            Err(E::UnknownProduct)
        );
    }
    for id in [T21, H6] {
        let target = format!("{}-{}", id.target, id.selector.to_ascii_lowercase());
        assert_eq!(
            verify_assigned_responses(&target, id.parent, id.selector, window(), &records(&frames)),
            Err(E::UnknownProduct)
        );
    }
}
