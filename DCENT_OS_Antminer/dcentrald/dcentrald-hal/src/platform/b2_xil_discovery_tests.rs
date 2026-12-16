// Directly observe the normal AM2 plan-bound GET_VERSION operation.
#[test]
fn b2_xil_dspic_discovery_reads_the_firmware_on_the_planned_address() {
    use crate::platform::sim::{SimModel, SimPlatform, TraceEvent};
    use dcentrald_common::runtime_hardware_recipe::{
        install, HardwareRecipeProfile, RuntimeHardwareRecipe,
    };
    use dcentrald_common::BoardDesc;

    // A recipe is immutable for the life of the daemon. Install it in a fresh
    // test process so no other HAL test can inherit this fixture.
    let module = module_path!().split_once("::").unwrap().1;
    let selector =
        format!("{module}::b2_xil_dspic_discovery_reads_the_firmware_on_the_planned_address");
    let args = ["--exact", selector.as_str(), "--nocapture"];
    if !std::env::args().skip(1).eq(args) {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .args(args)
            .output()
            .unwrap();
        let log = String::from_utf8(child.stdout).unwrap();
        assert!(
            child.status.success(),
            "{log}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(log.contains(&format!("{selector} ... ok")), "{log}");
        return;
    }

    let board = BoardDesc::lookup("am2-s19j").unwrap();
    install(
        RuntimeHardwareRecipe::resolve(
            board,
            "Zynq am2",
            "s19j-hybrid",
            HardwareRecipeProfile::Xil25Loki,
        )
        .unwrap(),
    )
    .unwrap();
    let plan = plan_from_observations(Some(board.board_target), &devices(&["/dev/ttyS1"])).unwrap();
    let presence =
        bind_am2_hashboard_presence(&plan, &plan.contexts()[0], vec![0x04, 0x11, 0x42]).unwrap();
    for firmware in [0x86, 0x89] {
        let platform = SimPlatform::new(SimModel::S19jPro);
        platform.set_dspic_firmware(firmware).unwrap();
        let service = platform.open_i2c_service(0).unwrap();
        let endpoint = discover_am2_controller_endpoint(&service, &presence).unwrap();
        assert_eq!(endpoint.address(), 0x20);
        assert_eq!(endpoint.observed_firmware(), Some(firmware));
        let mut writes = Vec::new();
        let mut reads = Vec::new();
        for event in platform.drain_i2c_trace().unwrap() {
            match event {
                TraceEvent::I2cTimeoutChanged { bus: 0, .. } => {}
                TraceEvent::I2cWrite {
                    bus: 0,
                    addr: 0x20,
                    bytes,
                } => writes.extend(bytes),
                TraceEvent::I2cRead {
                    bus: 0,
                    addr: 0x20,
                    bytes,
                } => reads.extend(bytes),
                other => panic!("unexpected discovery operation: {other:?}"),
            }
        }
        assert_eq!(writes, GET_VERSION_FRAMED);
        assert_eq!(reads, [0x17, 0x01, firmware, 0x00, 0x00]);
        assert!(!platform.i2c_voltage_enabled().unwrap());
    }
}
