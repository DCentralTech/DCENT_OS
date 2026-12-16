//! C43's flat IIC command register encodes the seven-bit destination in two
//! fields. On this fabric the 0x50 bank is AT24 and the 0x20 bank is PIC.
//! Apply the check at the raw MMIO store, including retry and cutoff callers.
use dcentrald_common::s9se_fpga::{IIC_COMMAND, IIC_READ_BIT};

pub(super) fn checked_store(
    offset: u32,
    word: u32,
    store: impl FnOnce(),
) -> Result<(), String> {
    // The high four address bits occupy bits 23..20. The low three
    // select the board (bits 18..16) and span all eight protected chips.
    if offset == IIC_COMMAND.byte_offset && (word >> 20) & 0xf == 0xa && word & IIC_READ_BIT == 0 {
        return Err("C43 AT24 data write denied".into());
    }
    store();
    Ok(())
}
