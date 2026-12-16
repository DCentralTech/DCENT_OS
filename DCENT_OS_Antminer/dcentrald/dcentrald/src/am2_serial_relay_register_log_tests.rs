use super::{
    execution_fence_domain, validate_serial_chip_address_window, SerialMiner, SerialSessionToken,
    ValidatedSerialBackend, ValidatedSerialChainAdmission,
};
use dcentrald_common::{AsicProtocolIdentity, BoardDesc};

#[path = "am2_relay_register_log_fixture.rs"]
mod fixture;

#[test]
fn am2_serial_cold_boot_register_log_keeps_uart_relay_at_stock_default() {
    let stages = ["bm1362_step4_115200", "bm1362_step6_fast_baud"];
    fixture::check_wire_log(
        "serial_mining::am2_relay_register_log_tests::am2_serial_cold_boot_register_log_keeps_uart_relay_at_stock_default",
        "serial",
        stages.len(),
        |backend, path| {
            let identity = AsicProtocolIdentity::Bm1362;
            let dispatch = crate::admit_board_desc_runtime_dispatch(
                BoardDesc::lookup("am2-s19j"),
                crate::RuntimeDispatchKind::Serial,
                true,
                Some(identity),
            )
            .unwrap()
            .require_serial_asic_protocol(identity)
            .unwrap();

            // BM1362 ChipAddress response from an unassigned chip.
            let mut body = [0x13, 0x62, 3, 0, 0, 0, 0, 0, 0];
            body[8] = dcentrald_asic::protocol::bm13xx_command_response_crc5(&body[..8]);
            let window = validate_serial_chip_address_window([body.as_slice()]).unwrap();
            let admission =
                ValidatedSerialChainAdmission::bind_route(dispatch, 0, path, 115_200, 126, window)
                    .unwrap();
            let (execution, _terminal) =
                execution_fence_domain(SerialSessionToken::from_validated_for_test(&admission));
            let serial = ValidatedSerialBackend::new(backend, execution);
            for stage in stages {
                SerialMiner::maybe_write_bm1362_uart_relay(&serial, stage).unwrap();
            }
            serial
                .send_write_reg_broadcast_bm1397plus(fixture::CONTROL.0, fixture::CONTROL.1)
                .unwrap();
        },
    );
}
