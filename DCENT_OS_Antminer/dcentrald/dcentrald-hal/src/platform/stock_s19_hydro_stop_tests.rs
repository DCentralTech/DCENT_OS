use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize};
use std::sync::mpsc;
use std::time::Duration;

const BOOT: &str = "00112233-4455-6677-8899-aabbccddeeff";
fn boot() -> BootBinding {
    BootBinding::checked(BOOT.into(), TARGET.into()).unwrap()
}
struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "dcent-hydro-stop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).unwrap();
        let node = path.join("gpiochip906/device/of_node");
        std::fs::create_dir_all(&node).unwrap();
        std::fs::write(path.join("gpiochip906/base"), "906").unwrap();
        std::fs::write(path.join("gpiochip906/ngpio"), "118").unwrap();
        std::fs::write(node.join("compatible"), b"xlnx,zynq-gpio-1.0\0").unwrap();
        std::fs::write(node.join("reg"), [0xe0, 0, 0xa0, 0, 0, 0, 0x10, 0]).unwrap();
        std::fs::create_dir(path.join("gpio907")).unwrap();
        std::fs::write(path.join("gpio907/active_low"), "0").unwrap();
        std::fs::write(path.join("gpio907/direction"), "out").unwrap();
        std::fs::write(path.join("gpio907/value"), "0").unwrap();
        Self(path)
    }
    fn text(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
struct Regs {
    _retained_lease: Option<File>,
    plug: AtomicU32,
    reads: AtomicUsize,
}
impl super::super::Registers for Regs {
    fn read(&self, offset: u32) -> Result<u32, String> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        match offset {
            0 => Ok(0xc501),
            8 => Ok(self.plug.load(Ordering::SeqCst)),
            _ => Err("test attempted non-observation MMIO".into()),
        }
    }
    fn write(&self, _: u32, _: u32) -> Result<(), String> {
        Err("STOP tests have no raw write transport".into())
    }
}
fn observed_management() -> (Arc<StockHydroPicOwner>, Arc<Regs>) {
    let registers = Arc::new(Regs {
        _retained_lease: None,
        plug: AtomicU32::new(15),
        reads: AtomicUsize::new(0),
    });
    let mut owner =
        StockHydroPicOwner::observe(registers.clone(), Arc::new(super::super::RealDelay)).unwrap();
    // Explicit injected unit fixture; no public production boot-token issuer.
    Arc::get_mut(&mut owner).unwrap().boot = Some(boot());
    (owner, registers)
}
struct RecordedGpio {
    writes: Arc<AtomicUsize>,
    fail: Arc<AtomicBool>,
}
impl StopGpio for RecordedGpio {
    fn high_and_readback(&mut self) -> Result<(), String> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.fail.swap(false, Ordering::SeqCst) {
            Err("injected actual-readback failure shape".into())
        } else {
            Ok(())
        }
    }
}
fn recorded() -> (Arc<StockHydroStopOwner>, Arc<AtomicUsize>, Arc<AtomicBool>) {
    let writes = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let (stop, initial) = StockHydroStopOwner::acquire(
        boot(),
        Box::new(RecordedGpio {
            writes: writes.clone(),
            fail: fail.clone(),
        }),
    )
    .unwrap();
    assert!(!initial.is_terminal());
    assert!(initial.belongs_to(&stop));
    (stop, writes, fail)
}

#[test]
fn actual_owned_fds_cut_before_any_management_exists_and_drop_never_restores() {
    let fixture = Fixture::new();
    let io = NativeStopGpio::open_at(&fixture.0).unwrap();
    let before = Instant::now();
    let (stop, receipt) = StockHydroStopOwner::acquire(boot(), Box::new(io)).unwrap();
    assert!(receipt.acquired_at() >= before && receipt.acquired_at() <= Instant::now());
    assert!(!receipt.is_terminal() && !stop.terminal());
    assert_eq!(fixture.text("gpio907/direction"), "high");
    assert_eq!(fixture.text("gpio907/value"), "1");
    drop(stop);
    assert_eq!(fixture.text("gpio907/value"), "1");
}

#[test]
fn retained_actual_attribute_fds_do_not_follow_a_replacement_value_path() {
    let fixture = Fixture::new();
    let io = NativeStopGpio::open_at(&fixture.0).unwrap();
    std::fs::rename(
        fixture.0.join("gpio907/value"),
        fixture.0.join("gpio907/retained-value"),
    )
    .unwrap();
    std::fs::write(fixture.0.join("gpio907/value"), "0").unwrap();
    let (_, receipt) = StockHydroStopOwner::acquire(boot(), Box::new(io)).unwrap();
    assert!(!receipt.is_terminal());
    assert_eq!(fixture.text("gpio907/retained-value"), "1");
    assert_eq!(fixture.text("gpio907/value"), "0");
}

#[test]
fn foreign_controller_allocation_dt_raw_polarity_and_symlink_attributes_write_nothing() {
    for case in 0..6 {
        let fixture = Fixture::new();
        match case {
            0 => std::fs::write(fixture.0.join("gpiochip906/base"), "905").unwrap(),
            1 => std::fs::write(
                fixture.0.join("gpiochip906/device/of_node/compatible"),
                b"foreign,gpio\0",
            )
            .unwrap(),
            2 => {
                std::fs::write(fixture.0.join("gpiochip906/device/of_node/reg"), [0u8; 8]).unwrap()
            }
            3 => std::fs::write(fixture.0.join("gpio907/active_low"), "1").unwrap(),
            4 => {
                std::fs::create_dir(fixture.0.join("gpiochip-other")).unwrap();
                std::fs::write(fixture.0.join("gpiochip-other/base"), "906").unwrap();
                std::fs::write(fixture.0.join("gpiochip-other/ngpio"), "118").unwrap();
                std::fs::create_dir_all(fixture.0.join("gpiochip-other/device/of_node")).unwrap();
                std::fs::write(
                    fixture.0.join("gpiochip-other/device/of_node/compatible"),
                    b"xlnx,zynq-gpio-1.0\0",
                )
                .unwrap();
                std::fs::write(
                    fixture.0.join("gpiochip-other/device/of_node/reg"),
                    [0xe0, 0, 0xa0, 0, 0, 0, 0x10, 0],
                )
                .unwrap();
            }
            5 => {
                std::fs::rename(
                    fixture.0.join("gpio907/value"),
                    fixture.0.join("gpio907/original-value"),
                )
                .unwrap();
                symlink("original-value", fixture.0.join("gpio907/value")).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(NativeStopGpio::open_at(&fixture.0).is_err(), "case{case}");
        assert_eq!(fixture.text("gpio907/value"), "0");
        assert_eq!(fixture.text("gpio907/direction"), "out");
    }
}

#[test]
fn initial_off_joins_actual_same_owner_later_without_factory_census_or_iic_writes() {
    let (stop, writes, _) = recorded();
    let (management, registers) = observed_management();
    let joined = stop.bind_management(management.clone()).unwrap();
    assert!(Arc::ptr_eq(joined.management(), &management));
    assert!(!joined.terminal() && !management.terminal());
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    assert_eq!(registers.reads.load(Ordering::SeqCst), 8);
    let (foreign, _) = observed_management();
    assert!(stop.bind_management(foreign).is_err());
}

#[test]
fn terminal_gpio_cut_does_not_wait_for_blocked_iic_lane_and_latches_same_owner() {
    let (stop, writes, _) = recorded();
    let (management, _) = observed_management();
    let joined = stop.bind_management(management.clone()).unwrap();
    let lane = management.lane.lock().unwrap();
    let (sent, received) = mpsc::channel();
    let worker = std::thread::spawn(move || sent.send(joined.terminal_stop()).unwrap());
    let receipt = received
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    assert!(receipt.belongs_to(&stop) && receipt.is_terminal());
    assert!(management.terminal() && stop.terminal());
    assert_eq!(writes.load(Ordering::SeqCst), 2);
    drop(lane);
    worker.join().unwrap();
}

#[test]
fn failed_readback_never_mints_receipt_and_terminal_retry_remains_available() {
    let (stop, writes, fail) = recorded();
    let (management, _) = observed_management();
    stop.bind_management(management.clone()).unwrap();
    fail.store(true, Ordering::SeqCst);
    assert!(stop.terminal_stop().is_err());
    assert!(stop.terminal() && management.terminal());
    let retry = stop.terminal_stop().unwrap();
    assert!(retry.is_terminal() && retry.belongs_to(&stop));
    assert_eq!(writes.load(Ordering::SeqCst), 3);
    let (other, _, _) = recorded();
    assert!(!retry.belongs_to(&other));
}

#[test]
fn terminal_before_management_join_stays_terminal_and_changed_boot_or_pl_cannot_join() {
    let (stop, _, _) = recorded();
    stop.terminal_stop().unwrap();
    let (mut management, registers) = observed_management();
    Arc::get_mut(&mut management).unwrap().boot = None;
    assert!(stop.bind_management(management.clone()).is_err());
    Arc::get_mut(&mut management).unwrap().boot = Some(boot());
    registers.plug.store(7, Ordering::SeqCst);
    assert!(stop.bind_management(management.clone()).is_err());
    registers.plug.store(15, Ordering::SeqCst);
    let joined = stop.bind_management(management.clone()).unwrap();
    assert!(joined.terminal() && management.terminal());
}

#[test]
fn joined_stop_retains_actual_management_descriptor_until_last_stop_owner_drops() {
    let fixture = Fixture::new();
    let path = fixture.0.join("owned-portal.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    // Ordinary local FD/flock control only; no miner device is opened.
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let registers = Arc::new(Regs {
        _retained_lease: Some(file),
        plug: AtomicU32::new(15),
        reads: AtomicUsize::new(0),
    });
    let mut management =
        StockHydroPicOwner::observe(registers, Arc::new(super::super::RealDelay)).unwrap();
    Arc::get_mut(&mut management).unwrap().boot = Some(boot());
    let (stop, _, _) = recorded();
    let joined = stop.bind_management(management.clone()).unwrap();
    drop(management);
    drop(joined);
    let replacement = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert_ne!(
        unsafe { libc::flock(replacement.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EWOULDBLOCK)
    );
    drop(stop);
    assert_eq!(
        unsafe { libc::flock(replacement.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        unsafe { libc::flock(replacement.as_raw_fd(), libc::LOCK_UN) },
        0
    );
}

#[path = "stock_s19_hydro_prepower_tests.rs"]
mod prepower;
