#[path = "../src/platform/c43_fabric_admission.rs"]
mod fabric;

use serde_json::json;
use std::cell::Cell;

const PIN: &str = dcentrald_hal::platform::c43_bm1393::transport::C43_BITSTREAM_SHA256;
const BOOT: &str = "c3114a45-6699-48fd-b86f-92a1532b39db";

#[test]
fn fabric_fields_are_checked_before_mapping_and_c501_before_return() {
    for fault in ["none", "previous", "unfinished", "prog-low", "schema", "wrong-source",
                  "wrong-pin", "malformed", "map-failed", "read-failed", "wrong-version"] {
        let mut receipt = json!({"schema": 1, "boot_id": BOOT, "bitstream_sha256": PIN,
                                 "load_completed": true, "prog_done": true});
        match fault {
            "previous" => receipt["boot_id"] = json!("previous"),
            "unfinished" => receipt["load_completed"] = json!(false),
            "prog-low" => receipt["prog_done"] = json!(false),
            "schema" => receipt["schema"] = json!(2),
            "wrong-source" => receipt["bitstream_sha256"] = json!("foreign"),
            _ => {}
        }
        let document = if fault == "malformed" { "[]".into() } else { receipt.to_string() };
        let maps = Cell::new(0);
        let reads = Cell::new(0);
        let result = fabric::admit(&document, BOOT, if fault == "wrong-pin" { "other" } else { PIN },
            PIN, || {
                maps.set(maps.get() + 1);
                if fault == "map-failed" { Err("mapping failed".into()) } else { Ok(42) }
            }, |owner| {
                assert_eq!(*owner, 42);
                reads.set(reads.get() + 1);
                match fault {
                    "read-failed" => Err("version unavailable".into()),
                    "wrong-version" => Ok(0xc500),
                    _ => Ok(0xabc0_c501),
                }
            });
        assert_eq!(result.ok(), (fault == "none").then_some(42), "{fault}");
        assert_eq!(maps.get(), u8::from(matches!(fault, "none" | "map-failed" | "read-failed" | "wrong-version")), "{fault}");
        assert_eq!(reads.get(), u8::from(matches!(fault, "none" | "read-failed" | "wrong-version")), "{fault}");
    }
}
