#[cfg(feature = "sim-hal")]
#[test]
fn safe_off_requires_dispatch_stop_and_powerdown_readback() {
    use dcentrald_hal::platform::sim::{SimModel, SimPlatform};
    use std::time::{Duration, Instant};

    let platform = SimPlatform::new(SimModel::S9);
    let service = platform.open_i2c_service(0).unwrap();
    let endpoint = platform.pic16_endpoint(0, 0x55).unwrap();
    let admission = service.begin_pic16_admission([endpoint], 100).unwrap();
    let waiter = std::thread::spawn(move || admission.wait());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !waiter.is_finished() {
        assert!(Instant::now() < deadline, "PIC16 admission did not finish");
        platform
            .advance_i2c_time(Duration::from_millis(25))
            .unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut admitted = waiter.join().unwrap().unwrap();
    let outcome = service
        .pic16_safe_off_admitted_batch(&mut admitted)
        .unwrap();
    assert!(!outcome.all_disabled());
    assert_eq!(outcome.endpoints().len(), 1);
    assert!(service.terminal_safe_off_is_latched());
    assert!(service
        .set_voltage(0x55, dcentrald_hal::i2c::I2cPicFirmware::Unknown, 100)
        .is_err());
    let retry = service
        .pic16_safe_off_active_batch()
        .unwrap()
        .expect("retained epoch");
    assert_eq!(retry.batch_epoch(), outcome.batch_epoch());
    assert!(!retry.all_disabled());
    assert!(!platform.pic16_snapshot(0, 0x55).unwrap().voltage_enabled());
    drop(admitted);
    drop(service);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match platform.open_i2c_service(0) {
            Ok(_) => panic!("unconfirmed cut released its fabric"),
            Err(e) if e.to_string().contains("quarantined") => break,
            Err(_) if Instant::now() < deadline => std::thread::yield_now(),
            Err(e) => panic!("quarantine missing: {e}"),
        }
    }
}
