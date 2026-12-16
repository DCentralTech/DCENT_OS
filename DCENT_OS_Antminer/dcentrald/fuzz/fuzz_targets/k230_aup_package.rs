#![no_main]
//! K230 OTA/Udisk AUP package parser fuzz target (lane
//! prod-ready/fuzz-harnesses-20261011).
//!
//! Exercises every parse stage over arbitrary bytes: header/item-record
//! parse, per-item SHA-256 verification (the hostile `data_offset +
//! data_size` window), write-planning against every registry map, and the
//! CGMiner version-tail preflight when the input happens to be UTF-8.

use dcent_avalon_proto::k230_install::{
    plan_write_from_aup, DeviceIdentity, K230OtaAupPackage, K230_MODEL_MAPS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(pkg) = K230OtaAupPackage::parse(data) {
        let _ = pkg.verify(data);
        for map in K230_MODEL_MAPS {
            let _ = plan_write_from_aup(&pkg, map);
        }
    }
    if let Ok(tail) = core::str::from_utf8(data) {
        let _ = DeviceIdentity::parse_version_tail(tail);
    }
});
