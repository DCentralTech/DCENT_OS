//! Canonical AM2 Zynq PL-UART to hashboard-slot/controller mapping.
//!
//! This leaf owns the four-slot topology shared by planning and HAL discovery.
//! It does not grant hardware authority; it only prevents duplicate tables from
//! drifting as lifecycle evidence is layered above it.

pub const AM2_SLOT_COUNT: usize = 4;

pub const AM2_SLOT_UARTS: [&str; AM2_SLOT_COUNT] =
    ["/dev/ttyS1", "/dev/ttyS2", "/dev/ttyS3", "/dev/ttyS4"];

pub const AM2_SLOT_DSPIC_ADDRS: [u8; AM2_SLOT_COUNT] = [0x20, 0x21, 0x22, 0x23];

/// TWIN-SCOPE OPT-IN — emulation-twin serial admission (campaign fold C1-F2).
///
/// QEMU's zynq machine exposes its two PS Cadence UARTs as `/dev/ttyPS0/1`;
/// the am2 chain UARTs are PL IPs and never enumerate as `/dev/ttyS*` in the
/// twin guest, so an unmodified capsule cannot name a chain UART there without
/// this explicit opt-in (wave-3 I3 finding F4).
///
/// Scope contract (loud on purpose):
/// - `DCENT_TWIN_SERIAL_TTYPS=1` is for the QEMU emulation twin ONLY. NEVER set
///   it on real hardware: production am2 chain UARTs stay `/dev/ttyS1..ttyS4`.
/// - It adds no electrical capability — it admits one device NAME. Baud, chain
///   count, duplicate-path, topology-shape, and every other validation are
///   untouched.
/// - Only exactly [`TWIN_SINGLE_CHAIN_UART`] is admitted, mapping to slot 0
///   (the `a lab unit`-proven primary single-chain slot, dsPIC 0x20). `ttyPS0` is the
///   twin console; every other `ttyPS*`/non-ttyS name is still refused.
/// - Default (unset, or any value other than exactly `1`) is byte-identical
///   fail-closed behavior.
///
/// Read raw (not through `lab_env`) because the twin runs the UNMODIFIED
/// signed capsule binary, and Beta/Stable capsule builds refuse the `lab`
/// feature (`scripts/build_release_capsule.sh`).
pub const TWIN_SERIAL_TTYPS_ENV: &str = "DCENT_TWIN_SERIAL_TTYPS";

/// The twin's single chain UART: QEMU cadence UART 1 (UART 0 is the console).
pub const TWIN_SINGLE_CHAIN_UART: &str = "/dev/ttyPS1";

/// Truthy only when [`TWIN_SERIAL_TTYPS_ENV`] is exactly `1`.
pub fn twin_serial_ttyps_admitted() -> bool {
    std::env::var(TWIN_SERIAL_TTYPS_ENV).as_deref() == Ok("1")
}

pub fn slot_for_uart(serial_device: &str) -> Option<u8> {
    slot_for_uart_admitting_twin_ttyps(serial_device, twin_serial_ttyps_admitted())
}

/// Pure form of [`slot_for_uart`] with the twin admission decided by the
/// caller (tests and audits pin the mapping without touching the environment).
pub fn slot_for_uart_admitting_twin_ttyps(
    serial_device: &str,
    admit_twin_ttyps: bool,
) -> Option<u8> {
    if admit_twin_ttyps && serial_device == TWIN_SINGLE_CHAIN_UART {
        return Some(0);
    }
    AM2_SLOT_UARTS
        .iter()
        .position(|candidate| *candidate == serial_device)
        .and_then(|slot| u8::try_from(slot).ok())
}

pub fn dspic_address_for_slot(slot: u8) -> Option<u8> {
    AM2_SLOT_DSPIC_ADDRS.get(usize::from(slot)).copied()
}

pub fn uart_for_slot(slot: u8) -> Option<&'static str> {
    AM2_SLOT_UARTS.get(usize::from(slot)).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_slots_round_trip() {
        for slot in 0..AM2_SLOT_COUNT as u8 {
            let uart = uart_for_slot(slot).unwrap();
            assert_eq!(slot_for_uart(uart), Some(slot));
            assert_eq!(dspic_address_for_slot(slot), Some(0x20 + slot));
        }
        assert_eq!(slot_for_uart("/dev/ttyS5"), None);
        assert_eq!(dspic_address_for_slot(4), None);
    }

    #[test]
    fn ttyps_is_refused_by_default_fail_closed() {
        // (a) Without the explicit twin opt-in, every ttyPS name is refused —
        // the default behavior is byte-identical to the pre-fold table.
        assert_eq!(
            slot_for_uart_admitting_twin_ttyps("/dev/ttyPS1", false),
            None
        );
        assert_eq!(
            slot_for_uart_admitting_twin_ttyps("/dev/ttyPS0", false),
            None
        );
        assert_eq!(
            slot_for_uart_admitting_twin_ttyps("/dev/ttyPS0", true),
            None
        );
    }

    #[test]
    fn ttyps_flag_admits_only_tty_ps1_as_the_single_chain_slot() {
        // (b) With the flag, exactly TWIN_SINGLE_CHAIN_UART maps to slot 0.
        assert_eq!(
            slot_for_uart_admitting_twin_ttyps(TWIN_SINGLE_CHAIN_UART, true),
            Some(0)
        );
        // (c) The flag admits ONLY ttyPS1 — other ttyPS indexes and unrelated
        // prefixes stay refused even when the flag is set.
        for refused in [
            "/dev/ttyPS0",
            "/dev/ttyPS2",
            "/dev/ttyPS10",
            "/dev/ttyUSB0",
            "/dev/ttyACM0",
            "ttyPS1",
            "/dev/ttyS5",
        ] {
            assert_eq!(
                slot_for_uart_admitting_twin_ttyps(refused, true),
                None,
                "flag must not admit '{refused}'"
            );
        }
    }

    #[test]
    fn ttyps_flag_does_not_weaken_the_canonical_table() {
        // (d) The canonical ttyS table is identical with and without the flag.
        for uart in AM2_SLOT_UARTS {
            assert_eq!(
                slot_for_uart_admitting_twin_ttyps(uart, false),
                slot_for_uart_admitting_twin_ttyps(uart, true)
            );
        }
    }
}
