// This runs inside the stock FPGA register-recorder fixture. Observe the
// downstream MMIO history as well as the caller's attempted-write flag.
#[test]
fn b2_protected_factory_pages_only_accept_the_indexed_read_command() {
    let registers = RecordingRegisters::new(&[0], 1);
    let owner = make_owner(registers.clone());
    for slot in 0..8_u32 {
        let route = 0x00a0_0000 | (slot << 16);
        for opcode in [0, 0x0100_0000, 0x0200_0000, 0x0300_0000, 0x0308_0001] {
            let mut attempted = false;
            assert!(owner.command_tracked(route | opcode, deadline(), &mut attempted).is_err());
            assert!(!attempted);
        }
    }
    assert!(registers.state.lock().unwrap().writes.is_empty());
    owner.command(0x0040_0055, deadline()).unwrap(); // ordinary PIC write
    owner.command(0x03a8_ff00, deadline()).unwrap(); // EEPROM register 255, slot zero
    assert_eq!(registers.state.lock().unwrap().writes, [(0x30, 0x0040_0055), (0x30, 0x03a8_ff00)]);
}
