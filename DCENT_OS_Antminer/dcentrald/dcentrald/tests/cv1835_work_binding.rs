//! Ordinarily constructed work windows consume a verified enumeration receipt.
//! No UART, supply, pool connection or externally measured epoch is simulated.
#[path = "../src/serial_mining/cv1835.rs"]
mod cv1835;
#[path = "../src/serial_mining/cv1835_enumeration.rs"]
mod cv1835_enumeration;
#[path = "fixtures/cv1835_work_data.rs"]
mod work_data;

use cv1835::{
    CvWorkWindow, WorkEndpoint,
    WorkFormat::{self, *},
};
use cv1835_enumeration::{verify_assigned_responses, Enumeration, ReceiveWindow, Response};
use dcentrald_common::s19k_bm1366_uart_rx as rx;
use dcentrald_stratum::WorkGeneration;
use std::num::NonZeroU64;
use work_data::{bytes, work, GEN, KAT};

struct Product {
    target: &'static str,
    parent: &'static str,
    selector: &'static str,
    chip: u16,
    population: u8,
}

const J: Product = Product {
    target: "cv1835-s19jpro-bhb42601",
    selector: "BHB42601",
    chip: 0x1362,
    population: 126,
    parent: "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5",
};
const K: Product = Product {
    target: "cv1835-s19kpro-nopic-bhb56902",
    selector: "BHB56902",
    chip: 0x1366,
    population: 77,
    parent: "46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c",
};
const XP: Product = Product {
    target: "cv1835-s19xp-bhb56801",
    selector: "BHB56801",
    chip: 0x1366,
    population: 110,
    parent: "caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2",
};

fn scope(slot: u8, epoch: u64) -> ReceiveWindow {
    ReceiveWindow {
        slot,
        epoch: NonZeroU64::new(epoch).unwrap(),
    }
}

fn census(product: &Product, window: ReceiveWindow) -> Enumeration<'static> {
    let frames: Vec<_> = (0..product.population)
        .map(|i| {
            let mut reply = rx::bm1366_chip_address_uart(i * 2);
            reply[2..4].copy_from_slice(&product.chip.to_be_bytes());
            reply[4] = if product.chip == 0x1362 { 3 } else { 0 };
            reply[10] = rx::command_response_crc5(&reply[2..10]);
            reply
        })
        .collect();
    let responses: Vec<_> = frames
        .iter()
        .map(|f| Response { window, wire: f })
        .collect();
    verify_assigned_responses(
        product.target,
        product.parent,
        product.selector,
        window,
        &responses,
    )
    .unwrap()
}

fn route(product: &Product, format: WorkFormat) -> WorkEndpoint<'static> {
    WorkEndpoint {
        target: product.target,
        format,
        window: scope(1, 7),
    }
}

#[test]
fn crossed_census_or_transport_cannot_dispatch_or_credit() {
    let data: serde_json::Value = serde_json::from_str(KAT).unwrap();
    let row = &data["rows"][0];
    let job = work(&data, row);
    let raw = bytes::<11>(row["rx"]["k"].as_str().unwrap());
    let k = route(&K, Bm1366K);
    let alternatives = [
        WorkEndpoint {
            target: "cv1835-s19kpro-nopic-bhb56903",
            ..k
        },
        WorkEndpoint {
            window: scope(2, 7),
            ..k
        },
        WorkEndpoint {
            window: scope(1, 8),
            ..k
        },
        WorkEndpoint {
            format: Bm1366Xp,
            ..k
        },
        WorkEndpoint {
            format: Bm1362Factory,
            ..k
        },
        route(&XP, Bm1366Xp),
    ];
    for wrong in alternatives {
        assert!(CvWorkWindow::from_enumeration(census(&K, k.window), wrong, GEN).is_none());
    }
    assert!(
        CvWorkWindow::from_enumeration(census(&K, k.window), k, WorkGeneration::UNTRACKED)
            .is_none()
    );
    let mut bounded = CvWorkWindow::from_enumeration(census(&K, k.window), k, GEN).unwrap();
    for wrong in alternatives {
        assert!(bounded
            .dispatch(wrong, job.clone(), |_| panic!("wrong endpoint transmitted"))
            .is_err());
    }
    assert_eq!(bounded.dispatch(k, job, |_| Ok(())).unwrap(), 0);
    for wrong in alternatives {
        assert!(bounded.receive(wrong, GEN, &raw, "test").is_none());
    }
    assert!(bounded
        .receive(
            k,
            WorkGeneration {
                job: GEN.job + 1,
                ..GEN
            },
            &raw,
            "test"
        )
        .is_none());
    assert!(bounded.receive(k, GEN, &raw, "test").is_some());
    assert!(bounded.receive(k, GEN, &raw, "test").is_none());
}

fn with_midstate_metadata(mut frame: [u8; 11], metadata: u8) -> [u8; 11] {
    frame[6] = metadata;
    for low in 0..32 {
        frame[10] = 0x80 | low;
        if rx::esp_rx_crc5_remainder(&frame) == Ok(0) {
            return frame;
        }
    }
    panic!("synthetic response has no valid CRC5");
}

#[test]
fn nonzero_midstate_is_interpreted_by_the_selected_work_dialect() {
    let data: serde_json::Value = serde_json::from_str(KAT).unwrap();
    let row = &data["rows"][1];
    for (product, format, key) in [
        (&J, Bm1362Local, "j"),
        (&J, Bm1362Factory, "j"),
        (&K, Bm1366K, "k"),
        (&XP, Bm1366Xp, "xp"),
    ] {
        let endpoint = route(product, format);
        let mut bounded =
            CvWorkWindow::from_enumeration(census(product, endpoint.window), endpoint, GEN)
                .unwrap();
        bounded
            .dispatch(endpoint, work(&data, &data["rows"][0]), |_| Ok(()))
            .unwrap();
        bounded
            .dispatch(endpoint, work(&data, row), |tx| {
                assert_eq!(tx[5], 1);
                Ok(())
            })
            .unwrap();
        let raw = bytes::<11>(row["rx"][key].as_str().unwrap());
        let changed = with_midstate_metadata(raw, 1);
        assert_eq!(rx::esp_rx_crc5_remainder(&changed), Ok(0));
        if matches!(format, Bm1362Local | Bm1362Factory) {
            assert!(bounded.receive(endpoint, GEN, &changed, "test").is_none());
            assert!(bounded.receive(endpoint, GEN, &raw, "test").is_some());
        } else {
            // XP credits the actual full header. Braiins fill has implicit slot
            // zero. Differing metadata may not mint a second credit for either.
            let share = bounded.receive(endpoint, GEN, &changed, "test").unwrap();
            assert_eq!(share.version_bits.as_deref(), Some("00002000"));
            assert!(bounded.receive(endpoint, GEN, &raw, "test").is_none());
        }
    }
}
