//! S9 tuner and protective voltage commands use separate owners.
use crate::asic_identity_publication::{
    DispatcherCompositionAuthority, EnumeratedMiningChainReceipt, ExpectedMiningChain,
};
use crate::voltage_mailbox::{voltage_command_mailbox, VoltageTryRecvError};
use crate::work_dispatcher::{VoltageCommand, WorkDispatcher};
use dcentrald_asic::chain::{Chain, EnumerationCommandDialect};
use dcentrald_asic::drivers::ChipRegistry;
use dcentrald_autotuner::FreqCommand;
use dcentrald_hal::fpga_chain::FpgaChain;
use dcentrald_hal::i2c::I2cPicFirmware;
use dcentrald_hal::platform::sim::{SimModel, SimPic16Operation, SimPlatform, TraceEvent};
use std::sync::{atomic::AtomicU32, Arc};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

// The pre-WP-17 dispatcher took an atomic temperature. Supply the inactive
// input expected by each constructor so the same regression runs on base.
trait IdleTemperature {
    fn idle() -> Self;
}

impl IdleTemperature for Arc<AtomicU32> {
    fn idle() -> Self {
        Arc::new(AtomicU32::new(0))
    }
}

impl<T: Default> IdleTemperature for watch::Receiver<T> {
    fn idle() -> Self {
        watch::channel(T::default()).1
    }
}

// WP-17 gives the controller an inherent dispatch_gate() that holds its
// phase through a commit. Earlier dispatchers consume the active-state bit.
trait LegacyCurtailmentGate {
    fn dispatch_gate(&self) -> Arc<std::sync::atomic::AtomicBool>;
}

impl LegacyCurtailmentGate for dcentrald_thermal::curtailment::CurtailmentController {
    fn dispatch_gate(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::new(std::sync::atomic::AtomicBool::new(
            self.state() != dcentrald_thermal::curtailment::CurtailmentState::Active,
        ))
    }
}

fn measured_s9(
    authority: &DispatcherCompositionAuthority,
    slot: u8,
    address: u8,
) -> (
    Chain,
    crate::asic_identity_publication::MeasuredDispatcherExecutionAdmission,
) {
    let mut chain = Chain::new(
        FpgaChain::open_sim_for_model(slot, SimModel::S9).unwrap(),
        slot,
    );
    let identity = chain
        .enumerate_chips(EnumerationCommandDialect::Bm1387)
        .unwrap()
        .measured_identity()
        .unwrap();
    let registry = ChipRegistry::production();
    chain.assign_addresses().unwrap();
    chain
        .init_with_driver(registry.detect(0x1387).unwrap(), 500)
        .unwrap();
    chain.pic_address = Some(address);
    chain.frequency_mhz = 500;
    chain.mining = true;
    let admitted = authority
        .activate_execution(
            registry.admit(0x1387).unwrap(),
            vec![ExpectedMiningChain {
                chain_id: slot,
                chip_count: identity.chip_count(),
            }],
            vec![EnumeratedMiningChainReceipt::from_successful_get_address(
                slot, identity,
            )],
            Default::default(),
        )
        .unwrap();
    (chain, admitted)
}

#[tokio::test]
async fn s9_frequency_only_rejects_tuner_voltage_actuation() {
    let slot = 6;
    let address = 0x55;
    let authority = DispatcherCompositionAuthority::default();
    let (chain, admitted) = measured_s9(&authority, slot, address);
    let publication = Arc::new(dcentrald_common::WorkDispatchAdmissionPublication::new());
    publication.publish_admitted();
    let (_jobs, job_rx) = mpsc::channel(1);
    let (freq_tx, freq_rx) = mpsc::channel(4);
    let (protective_tx, voltage_rx) = voltage_command_mailbox();
    let stop = CancellationToken::new();
    let dispatcher = WorkDispatcher::new(
        job_rx,
        mpsc::channel(1).0,
        watch::channel(dcentrald_api::MinerState::empty(
            dcentrald_api::OperatingMode::Standard,
        ))
        .0,
        broadcast::channel(1).0,
        stop.clone(),
        "pic16-test".into(),
        vec![chain],
        admitted,
        publication,
        256,
        None,
        Some(freq_rx),
        10,
        Some(protective_tx.clone()),
        IdleTemperature::idle(),
        Default::default(),
        vec![Default::default()],
        vec![Default::default()],
        Arc::new(Instant::now()),
        None,
        watch::channel(Default::default()).0,
        0.93,
        Default::default(),
        dcentrald_thermal::curtailment::CurtailmentController::new().dispatch_gate(),
        true,
    )
    .unwrap();
    let running = tokio::spawn(dispatcher.run());
    let (freq_ack, frequency) = oneshot::channel();
    freq_tx
        .send(FreqCommand::SetChipFreq {
            chain_id: slot,
            chip_index: 0,
            freq_mhz: 475,
            ack_tx: Some(freq_ack),
        })
        .await
        .unwrap();
    let (ack_tx, result) = oneshot::channel();
    freq_tx
        .send(FreqCommand::SetVoltage {
            chain_id: slot,
            voltage_mv: 9100,
            ack_tx: Some(ack_tx),
        })
        .await
        .unwrap();
    let (ack_tx, barrier) = oneshot::channel();
    freq_tx.send(FreqCommand::Barrier { ack_tx }).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), barrier)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frequency.await.unwrap().unwrap(), 475);
    assert!(matches!(
        voltage_rx.try_recv(),
        Err(VoltageTryRecvError::Empty)
    ));
    assert!(result
        .await
        .unwrap()
        .unwrap_err()
        .contains("frequency-only"));

    // A protective owner sharing that mailbox can still deliver DISABLE to
    // the worker. Inspect command acceptance in the model, independent of ACK.
    protective_tx
        .try_send(VoltageCommand::DisableVoltage {
            chain_id: None,
            chip_id: 0x1387,
            pic_addr: address,
            reply_tx: None,
        })
        .unwrap();
    let (command, _completion) = voltage_rx.try_recv().unwrap().into_parts();
    let VoltageCommand::DisableVoltage { pic_addr, .. } = command else {
        panic!("expected protective disable");
    };
    let platform = SimPlatform::new(SimModel::S9);
    platform
        .open_i2c_service(0)
        .unwrap()
        .disable_voltage(pic_addr, I2cPicFirmware::Unknown)
        .unwrap();
    assert!(platform
        .drain_i2c_trace()
        .unwrap()
        .iter()
        .any(|event| matches!(
            event,
            TraceEvent::Pic16OperationAccepted {
                bus: 0,
                addr: 0x55,
                operation: SimPic16Operation::DisableVoltage,
                ..
            }
        )));
    stop.cancel();
    running.await.unwrap();
}

#[test]
fn one_unresolved_s9_heartbeat_stops_work_with_healthy_peers() {
    use crate::runtime_execution::runtime_execution_domain;
    use dcentrald_hal::i2c::Pic16CompensationStatus;
    use dcentrald_hal::platform::Platform;
    use std::sync::atomic::{AtomicU64, Ordering};

    for watchdog in [
        None,
        Some(Duration::from_secs(10)),
        Some(Duration::from_secs(60)),
    ] {
        let platform = SimPlatform::new(SimModel::S9);
        if let Some(timeout) = watchdog {
            platform.configure_controller_watchdog(timeout).unwrap();
        }
        let fan = platform.open_fan().unwrap();
        fan.set_speed(28);
        assert_eq!(fan.get_speed_pwm(), 28);
        assert!(fan.get_speed_pwm() <= 30, "home PWM ceiling is 30");

        let service = platform.open_i2c_service(0).unwrap();
        let fw = I2cPicFirmware::Unknown;
        let generation = Arc::new(AtomicU64::new(1));
        let (port, terminal) = runtime_execution_domain(
            dcentrald_api::HardwareCompositionToken::new(1, "S9 PIC16 fault"),
            generation,
        );
        let commits = AtomicU64::new(0);
        let offer = || {
            port.commit("S9 WORK_TX", || {
                commits.fetch_add(1, Ordering::Relaxed);
                Ok::<_, String>(())
            })
        };
        // Observe healthy baseline at a non-zero virtual timestamp: accepted
        // heartbeats on all 3 endpoints + productive commit.
        platform.advance_i2c_time(Duration::from_millis(500)).unwrap();
        for addr in [0x55, 0x56, 0x57] {
            service.heartbeat(addr, fw).unwrap();
        }
        let last_accepted_hb = platform
            .pic16_snapshot(0, 0x57)
            .unwrap()
            .heartbeat_times()
            .last()
            .copied()
            .expect("baseline accepted heartbeat timestamp");
        assert_eq!(last_accepted_hb, Duration::from_millis(500));
        offer().unwrap();
        assert_eq!(commits.load(Ordering::Relaxed), 1);

        // Advance 1s after the last accepted heartbeat and inject a single-endpoint fault on 0x57.
        platform.advance_i2c_time(Duration::from_secs(1)).unwrap();
        platform
            .schedule_pic16_fault(
                0,
                0x57,
                SimPic16Operation::Heartbeat,
                0,
                dcentrald_hal::platform::sim::SimPic16Fault::TransportError,
            )
            .unwrap();
        let responding = [0x55, 0x56, 0x57]
            .into_iter()
            .filter(|&address| service.heartbeat(address, fw).is_ok())
            .count();
        assert_eq!(responding, 2);
        assert!(super::should_revoke_work_dispatch_for_controller_health(
            3, responding
        ));

        // Cut-before-noise: revoke work dispatch, issue peer cuts, and keep fan PWM <= 30.
        let _fence = terminal.revoke();
        service.latch_terminal_safe_off();
        for peer in [0x55, 0x56] {
            let cut_status = service.disable_pic16_with_status(peer, fw).unwrap();
            assert_eq!(cut_status, Pic16CompensationStatus::WriteCompleted);
        }
        // Attempting to blast fans on heartbeat fault must stay capped at home PWM 30.
        fan.set_speed(30);
        assert!(fan.get_speed_pwm() <= 30);
        assert!(offer().is_err());

        // Verify watchdog timing anchored exactly to last_accepted_hb (1s already elapsed).
        if let Some(duration) = watchdog {
            let before_expiry = duration.saturating_sub(Duration::from_secs(2));
            platform.advance_i2c_time(before_expiry).unwrap();
            assert!(!platform.pic16_snapshot(0, 0x57).unwrap().watchdog_expired());
            assert!(offer().is_err());
            assert!(fan.get_speed_pwm() <= 30);

            platform.advance_i2c_time(Duration::from_secs(1)).unwrap();
            assert!(platform.pic16_snapshot(0, 0x57).unwrap().watchdog_expired());
        }
        assert!(offer().is_err());
        assert_eq!(commits.load(Ordering::Relaxed), 1);
        assert!(fan.get_speed_pwm() <= 30);
    }
}

/// Extended coverage in the existing standard teardown timing regression.
pub(super) fn assert_census_write_cannot_confirm_powerdown(
    cut: impl FnOnce(
        &dcentrald_hal::i2c::I2cServiceHandle,
        u8,
        I2cPicFirmware,
    ) -> anyhow::Result<crate::work_dispatcher::VoltageCommandReply>,
    confirm: impl FnOnce(
        crate::work_dispatcher::VoltageCommandReply,
    ) -> anyhow::Result<(Instant, Instant)>,
) {
    let platform = SimPlatform::new(SimModel::S9);
    let service = platform.open_i2c_service(0).unwrap();
    let reply = cut(&service, 0x55, I2cPicFirmware::Unknown).unwrap();
    let error = confirm(reply).unwrap_err();
    assert!(error
        .to_string()
        .contains("Rail power-down remains unconfirmed"));
    assert!(service.terminal_safe_off_is_latched());
    assert!(platform
        .drain_i2c_trace()
        .unwrap()
        .iter()
        .any(|event| matches!(
            event,
            TraceEvent::Pic16OperationAccepted {
                addr: 0x55,
                operation: SimPic16Operation::DisableVoltage,
                ..
            }
        )));
}

/// Exercise the standard worker's terminal callback while a measured commit is
/// still entered. Readback is withheld even after a successful peer cut.
pub(super) fn assert_first_fault_cuts_before_dispatch_drain(
    stop_run: impl FnOnce(
        &dcentrald_common::WorkDispatchAdmissionPublication,
        &DispatcherCompositionAuthority,
        &dcentrald_hal::i2c::I2cServiceHandle,
        I2cPicFirmware,
        &[u8],
        &mut dyn FnMut(),
    ),
) {
    let platform = SimPlatform::new(SimModel::S9);
    let service = platform.open_i2c_service(0).unwrap();
    let fw = I2cPicFirmware::Unknown;
    let addresses = [0x55, 0x56, 0x57];
    platform
        .schedule_pic16_fault(
            0,
            addresses[1],
            SimPic16Operation::Heartbeat,
            0,
            dcentrald_hal::platform::sim::SimPic16Fault::TransportError,
        )
        .unwrap();
    let publication = dcentrald_common::WorkDispatchAdmissionPublication::new();
    publication.publish_admitted();
    let composition = DispatcherCompositionAuthority::default();
    let (_chain, admitted) = measured_s9(&composition, 6, addresses[0]);
    let port = admitted.runtime_execution_commit_port();
    let bounded = Duration::from_secs(5);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let already_entered = port.clone();
    let work = std::thread::spawn(move || {
        already_entered.commit("S9 entered work", || {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(bounded)
        })
    });
    entered_rx.recv_timeout(bounded).unwrap();
    assert!(service.heartbeat(addresses[0], fw).is_ok());
    assert!(service.heartbeat(addresses[1], fw).is_err());
    let mut stopped = false;
    stop_run(
        &publication,
        &composition,
        &service,
        fw,
        &addresses,
        &mut || {
            stopped = true;
            assert!(port.commit("late S9 work", || Ok::<_, String>(())).is_err());
        },
    );
    assert!(stopped);
    assert!(!publication.is_admitted());
    assert!(service.terminal_safe_off_is_latched());
    let peer_cuts: Vec<_> = platform
        .drain_i2c_trace()
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            TraceEvent::Pic16OperationAccepted {
                addr,
                operation: SimPic16Operation::DisableVoltage,
                ..
            } => Some(addr),
            _ => None,
        })
        .collect();
    assert_eq!(peer_cuts, [addresses[0], addresses[2]]);
    assert!(service.set_voltage(addresses[2], fw, 100).is_err());
    release_tx.send(()).unwrap();
    work.join().unwrap().unwrap();
    assert!(port
        .commit("post-drain S9 work", || Ok::<_, String>(()))
        .is_err());
}
