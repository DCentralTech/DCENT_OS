// Component control for the Linux I2C service. The fake accepts every wire
// operation so only the real service's address policy can deny a write.
#[test]
fn b2_linux_factory_addresses_emit_zero_generic_writes() {
    struct Recorder {
        identity: usize,
        transfers: Mutex<Vec<At24Transfer>>,
    }
    impl I2cSimBackend for Recorder {
        fn write(&self, bus: u8, addr: u8, data: &[u8]) -> Result<usize> {
            self.transfers.lock().unwrap().push((bus, addr, data.to_vec(), 0));
            Ok(data.len())
        }

        fn read(&self, bus: u8, addr: u8, data: &mut [u8]) -> Result<usize> {
            self.transfers.lock().unwrap().push((bus, addr, vec![], data.len()));
            data.fill(0x5a);
            Ok(data.len())
        }

        fn write_read(&self, bus: u8, addr: u8, selector: &[u8], data: &mut [u8]) -> Result<()> {
            self.transfers.lock().unwrap().push((bus, addr, selector.to_vec(), data.len()));
            data.fill(0x5a);
            Ok(())
        }

        fn service_identity(&self) -> Option<usize> {
            Some(self.identity)
        }
    }

    let backend = Arc::new(Recorder {
        identity: next_test_service_identity(),
        transfers: Mutex::new(Vec::new()),
    });
    let mut owner = spawn_owned_sim_i2c_service(23, backend.clone(), (0x50..=0x57).collect()).unwrap();
    let service = owner.request_handle();
    for addr in 0x50..=0x57 {
        let write = service.write_bytes(addr, &[0, 0x7f]).unwrap_err();
        assert!(write.to_string().contains("write denylist"), "{write}");
        let compound = service.write_read(addr, &[0], 1).unwrap_err();
        assert!(compound.to_string().contains("write denylist"), "{compound}");
        let steps = vec![I2cTransactionStep::Write(vec![0, 0x7f])];
        let transaction = service.transaction(addr, steps).unwrap_err();
        assert!(transaction.to_string().contains("write denylist"), "{transaction}");
    }
    assert!(backend.transfers.lock().unwrap().is_empty());
    service.write_bytes(0x20, &[0x55]).unwrap();
    let prefix = service.read_hashboard_eeprom_prefix_at(0x57, Instant::now() + Duration::from_secs(1)).unwrap();
    assert_eq!(prefix.as_slice(), &[0x5a; HASHBOARD_EEPROM_PREFIX_LEN]);
    assert_eq!(*backend.transfers.lock().unwrap(),
               [(23, 0x20, vec![0x55], 0), (23, 0x57, vec![0], HASHBOARD_EEPROM_PREFIX_LEN)]);
    drop(service);
    owner.close_and_join_until(Instant::now() + Duration::from_secs(2)).unwrap();
}
