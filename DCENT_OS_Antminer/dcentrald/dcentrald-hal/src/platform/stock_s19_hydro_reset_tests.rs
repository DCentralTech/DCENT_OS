use super::*;
use std::sync::atomic::{AtomicU32, AtomicUsize};

struct Recorded {
    plug: AtomicU32,
    reset: AtomicU32,
    gpio_writes: AtomicUsize,
    writes: Mutex<Vec<u32>>,
    bad_readback: AtomicBool,
    fail_gpio: AtomicBool,
}
impl super::super::super::Registers for Recorded {
    fn read(&self, offset: u32) -> Result<u32, String> {
        match offset {
            0 => Ok(0xc501),
            8 => Ok(self.plug.load(Ordering::SeqCst)),
            0x34 => Ok(self.reset.load(Ordering::SeqCst)),
            _ => Err("reset test attempted IIC/RX read".into()),
        }
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        assert_eq!(offset, 0x34);
        assert!(self.gpio_writes.load(Ordering::SeqCst) >= 2);
        self.writes.lock().unwrap().push(word);
        if !self.bad_readback.load(Ordering::SeqCst) {
            self.reset.store(word, Ordering::SeqCst);
        }
        Ok(())
    }
}
struct Gpio(Arc<Recorded>);
impl StopGpio for Gpio {
    fn high_and_readback(&mut self) -> Result<(), String> {
        self.0.gpio_writes.fetch_add(1, Ordering::SeqCst);
        if self.0.fail_gpio.load(Ordering::SeqCst) {
            Err("injected actual GPIO readback failure".into())
        } else {
            Ok(())
        }
    }
}
fn fixture(plug: u32, prior: u32) -> (JoinedStockHydroStopOwner, Arc<Recorded>) {
    let registers = Arc::new(Recorded {
        plug: AtomicU32::new(plug),
        reset: AtomicU32::new(prior),
        gpio_writes: AtomicUsize::new(0),
        writes: Mutex::new(Vec::new()),
        bad_readback: AtomicBool::new(false),
        fail_gpio: AtomicBool::new(false),
    });
    let boot =
        BootBinding::checked("00112233-4455-6677-8899-aabbccddeeff".into(), TARGET.into()).unwrap();
    let (stop, _) =
        StockHydroStopOwner::acquire(boot.clone(), Box::new(Gpio(registers.clone()))).unwrap();
    let mut management =
        StockHydroPicOwner::observe(registers.clone(), Arc::new(super::super::super::RealDelay))
            .unwrap();
    // Private unit fixture, never a production boot/target issuer.
    Arc::get_mut(&mut management).unwrap().boot = Some(boot);
    (stop.bind_management(management).unwrap(), registers)
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(1)
}

#[tokio::test]
async fn all_four_chain_rmw_operations_preserve_every_other_bit_and_same_owner() {
    let (joined, registers) = fixture(15, 0xa5a5_5a50);
    for chain in 0..4 {
        let before = registers.reset.load(Ordering::SeqCst);
        let first = joined
            .set_chain_reset_while_off(chain, true, deadline())
            .await
            .unwrap();
        assert_eq!(first.before(), before);
        assert_eq!(first.after(), before | (1 << chain));
        assert!(first.asserted() && first.same_owner(&joined));
        assert_eq!(first.chain(), chain);
        assert!(first.started_at() >= first.gpio_off().acquired_at());
        assert!(
            first.completed_at() >= first.started_at() && first.completed_at() <= Instant::now()
        );
        let second = joined
            .set_chain_reset_while_off(chain, false, deadline())
            .await
            .unwrap();
        assert_eq!(second.after(), before & !(1 << chain));
        assert_eq!(second.after() & !(1 << chain), before & !(1 << chain));
        assert!(!second.asserted());
        assert_eq!(
            registers.gpio_writes.load(Ordering::SeqCst),
            1 + (usize::from(chain) + 1) * 2
        );
    }
    assert_eq!(registers.writes.lock().unwrap().len(), 8);
    let (foreign, _) = fixture(15, 0);
    let observation = joined
        .set_chain_reset_while_off(0, true, deadline())
        .await
        .unwrap();
    assert!(!observation.same_owner(&foreign));
}

#[tokio::test]
async fn blocked_iic_and_rx_lanes_do_not_gate_the_distinct_reset_lane() {
    let (joined, registers) = fixture(15, 0);
    let management = joined.management.clone();
    let _iic = management.lane.lock().unwrap();
    let _rx = management.response_lane.lock().unwrap();
    let result = joined
        .set_chain_reset_while_off(2, true, deadline())
        .await
        .unwrap();
    assert_eq!(result.after(), 4);
    assert_eq!(*registers.writes.lock().unwrap(), [4]);
}

#[tokio::test]
async fn absent_out_of_range_expired_and_terminal_requests_write_nothing() {
    for (chain, expired, stopped) in [
        (1, false, false),
        (4, false, false),
        (0, true, false),
        (0, false, true),
    ] {
        let (joined, registers) = fixture(1, 0x1234_0000);
        if stopped {
            joined.terminal_stop().unwrap();
        }
        let until = if expired { Instant::now() } else { deadline() };
        assert!(joined
            .set_chain_reset_while_off(chain, true, until)
            .await
            .is_err());
        assert!(registers.writes.lock().unwrap().is_empty());
        assert_eq!(registers.reset.load(Ordering::SeqCst), 0x1234_0000);
    }
}

#[tokio::test]
async fn actual_gpio_population_or_reset_readback_failures_never_issue_success() {
    for case in 0..3 {
        let (joined, registers) = fixture(15, 0);
        match case {
            0 => registers.fail_gpio.store(true, Ordering::SeqCst),
            1 => registers.plug.store(7, Ordering::SeqCst),
            2 => registers.bad_readback.store(true, Ordering::SeqCst),
            _ => unreachable!(),
        }
        assert!(joined
            .set_chain_reset_while_off(3, true, deadline())
            .await
            .is_err());
        assert!(joined.management.terminal());
        assert_eq!(
            registers.writes.lock().unwrap().len(),
            usize::from(case == 2)
        );
    }
}

#[tokio::test]
async fn reset_lane_timeout_keeps_gpio_stop_independent_and_drain_joins_reset() {
    let (joined, registers) = fixture(15, 0);
    let management = joined.management.clone();
    let lane = management.reset_lane.lock().unwrap();
    let until = Instant::now() + Duration::from_millis(20);
    assert!(joined
        .set_chain_reset_while_off(0, true, until)
        .await
        .is_err());
    assert!(registers.writes.lock().unwrap().is_empty());
    assert!(joined.terminal_stop().unwrap().is_terminal());
    assert!(management
        .drain(Instant::now() + Duration::from_millis(20))
        .await
        .is_err());
    drop(lane);
    management.drain(deadline()).await.unwrap();
}
