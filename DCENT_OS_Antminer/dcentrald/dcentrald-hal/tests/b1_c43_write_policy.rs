//! Exercise the exact pre-store decision without mapping physical registers.
#[path = "../src/platform/c43_write_policy.rs"]
mod policy;

use dcentrald_common::s9se_fpga::{iic_command_store_word, pack_zynq_iic, IIC_COMMAND};
use std::cell::Cell;

#[test]
fn every_at24_data_write_is_rejected_before_store() {
    for address in 0x50..=0x57 {
        for bus in 0..4 {
            for addressed in [false, true] {
                for payload in [0, 0xff] {
                    let word = pack_zynq_iic(address, bus, false, addressed, 0xab, payload);
                    let writes = Cell::new(0);
                    let result = policy::checked_store(IIC_COMMAND.byte_offset, iic_command_store_word(word), || {
                        writes.set(writes.get() + 1);
                    });
                    assert_eq!(result.unwrap_err(), "C43 AT24 data write denied");
                    assert_eq!(writes.get(), 0);
                }
            }
        }
    }
}

#[test]
fn factory_reads_and_pic_writes_reach_the_intended_destination() {
    for chain in 0..8 {
        for (address, read, indexed, data) in [
            (0x50 | chain, true, true, 0),
            (0x20 | chain, false, false, 0x55),
            (0x20 | chain, false, false, 0), // PIC error flush
        ] {
            let word = iic_command_store_word(pack_zynq_iic(address, 0, read, indexed, 0xab, data));
            let stored = Cell::new(None);
            policy::checked_store(IIC_COMMAND.byte_offset, word, || stored.set(Some(word))).unwrap();
            assert_eq!(stored.get(), Some(word));
            assert_eq!((((word >> 20) & 15) << 3) | ((word >> 16) & 7), u32::from(address));
        }
    }
}
