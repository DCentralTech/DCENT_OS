// Exercise the production relay emitters through a local Linux pseudo-terminal.
// A marker after each call proves the reader reached that exact wire boundary.
#[cfg(test)]
#[test]
fn b3_bb_relay_wire_matrix() {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};

    const FLAG: &str = "DCENT_BM1362_ENABLE_UART_RELAY_LAB";
    const CASE: &str = "DCENT_TEST_B3_RELAY_CASE";
    let Ok(case) = std::env::var(CASE) else {
        for (name, value) in [
            ("absent", None),
            ("empty", Some("")),
            ("false", Some("false")),
            ("zero", Some("0")),
            ("capture", Some("1")),
        ] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "am3_bb_mining::tests::b3_bb_relay_wire_matrix",
                    "--nocapture",
                ])
                .env(CASE, name)
                .env_remove(FLAG)
                .env_remove(ENV_AM3_BB_SKIP_UART_RELAY)
                .env_remove(ENV_AM3_BB_LEGACY_INIT_ORDER)
                .env_remove(ENV_AM3_BB_SKIP_FAST_RELAY_AFTER_SWITCH);
            if let Some(value) = value {
                child.env(FLAG, value);
            }
            assert!(child.status().unwrap().success(), "wire case {name}");
        }
        return;
    };
    let (mut master_fd, mut slave_fd) = (-1, -1);
    // SAFETY: openpty initializes both descriptors. All optional arguments are null.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    // SAFETY: take ownership exactly once of the two distinct openpty results.
    let (mut master, slave) =
        unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };
    let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
    let mut uart = Am3BbChainUart::Kernel(
        SerialChainBackend::open_native_linux_only(0, &path, 115200).unwrap(),
    );
    for (stage, opcode, address) in [
        ("bm1362_pre_baud_broadcasts", 0x51, 0),
        ("per_chip", 0x41, 0x7e),
        ("bm1362_step6_fast_baud", 0x51, 0),
    ] {
        if stage == "per_chip" {
            bm1362_uart_relay_single(&mut uart, 0, address, stage).unwrap();
        } else {
            bm1362_uart_relay_bcast(&mut uart, 0, stage).unwrap();
        }
        uart.write_bytes(&[0xfe]).unwrap();
        let mut first = [0];
        master.read_exact(&mut first).unwrap();
        if cfg!(feature = "lab") && case == "capture" {
            for (reg, value) in [(0x2c, 0x007c0003u32), (0x34, 0x000f0003)] {
                assert_eq!(first[0], 0x55, "{stage}");
                let mut tail = [0; 10];
                master.read_exact(&mut tail).unwrap();
                assert_eq!(&tail[..5], &[0xaa, opcode, 9, address, reg], "{stage}");
                assert_eq!(&tail[5..9], &value.to_be_bytes(), "{stage}");
                master.read_exact(&mut first).unwrap();
            }
        }
        assert_eq!(first[0], 0xfe, "unexpected frame in {case} at {stage}");
    }

    // Observe the complete initializer as well. This catches writes introduced
    // at a new call site outside the three named emitter calls above.
    let capture = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        match master.read_to_end(&mut bytes) {
            Ok(_) => (),
            // Linux PTY masters return EIO when the last slave fd closes.
            Err(error) if error.raw_os_error() == Some(libc::EIO) => (),
            Err(error) => panic!("PTY capture failed: {error}"),
        }
        bytes
    });
    let initialized =
        bm1362_chip_init_one_chain(&mut uart, 0, 3_000_000, 0x3011, false, 2, 400, true).unwrap();
    assert_eq!(initialized.assigned_chips, 2);
    drop(uart);
    drop(slave);
    let bytes = capture.join().unwrap();
    let mut wire = bytes.as_slice();
    let mut fast_uart_seen = false;
    let mut relays = Vec::new();
    while !wire.is_empty() {
        assert!(wire.len() >= 4);
        assert_eq!(&wire[..2], &[0x55, 0xaa]);
        let size = usize::from(wire[3]) + 2;
        assert!(size <= wire.len());
        let (frame, remaining) = wire.split_at(size);
        wire = remaining;
        if frame[2] == 0x51 && frame[5] == 0x28 {
            fast_uart_seen = true;
        }
        if matches!(frame[2], 0x41 | 0x51) && matches!(frame[5], 0x2c | 0x34) {
            assert_eq!(frame.len(), 11);
            let value = u32::from_be_bytes(frame[6..10].try_into().unwrap());
            relays.push((fast_uart_seen, frame[2], frame[4], frame[5], value));
        }
    }
    assert!(fast_uart_seen);
    if cfg!(feature = "lab") && case == "capture" {
        let mut expected = Vec::new();
        for (fast, opcode, chip) in [
            (false, 0x41, 0),
            (false, 0x41, 128),
            (false, 0x51, 0),
            (true, 0x51, 0),
        ] {
            expected.push((fast, opcode, chip, 0x2c, 0x007c0003));
            expected.push((fast, opcode, chip, 0x34, 0x000f0003));
        }
        assert_eq!(relays, expected);
    } else {
        assert!(relays.is_empty(), "{case}: {relays:?}");
    }
    println!(
        "B3_RELAY_WIRE {}",
        serde_json::json!({
            "case": case, "lab": cfg!(feature = "lab"), "total_uart_bytes": bytes.len(),
            "assigned_fixture_chips": initialized.assigned_chips, "fast_uart_seen": fast_uart_seen,
            "relay_frames": relays
        })
    );
}
