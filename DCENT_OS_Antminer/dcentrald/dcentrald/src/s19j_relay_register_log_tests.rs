use super::{hybrid_send_write_reg_broadcast, maybe_write_bm1362_uart_relay};

#[path = "am2_relay_register_log_fixture.rs"]
mod fixture;

#[test]
fn cold_boot_register_log_keeps_uart_relay_at_stock_default() {
    let stages = [
        "bm1362_phase3b1_pre_gate",
        "bm1362_step4_115200",
        "bm1362_step6_fast_baud",
    ];
    fixture::check_wire_log(
        "s19j_hybrid_mining::relay_register_log_tests::cold_boot_register_log_keeps_uart_relay_at_stock_default",
        "s19j-hybrid",
        stages.len(),
        |serial, _path| {
            for stage in stages {
                maybe_write_bm1362_uart_relay(&serial, stage).unwrap();
            }
            hybrid_send_write_reg_broadcast(&serial, fixture::CONTROL.0, fixture::CONTROL.1).unwrap();
        },
    );
}
