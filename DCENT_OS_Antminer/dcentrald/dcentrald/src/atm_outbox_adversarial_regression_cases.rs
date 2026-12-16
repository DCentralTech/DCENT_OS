//! Genuine production outbox/producer/busy-entry/tuner-command tests.
//! No copied delivery state machine or hardware application implementation.
use super::{AtmStepOutbox, ThermalAction, thermal_atm_profile_reset_tick,
    thermal_atm_profile_step_tick, thermal_cooling_medium_change_command};
use crate::work_dispatcher::retain_frequency_command_unless_i2c_busy;
use dcentrald_autotuner::{AutoTuner, AutoTunerCommand, AutoTunerCommandResult,
    AutoTunerCommandStatus, FreqCommand, FrequencyLimitSource, PowerCalibration};
use dcentrald_autotuner::config::AutoTunerConfig;
use dcentrald_common::cooling_medium::CoolingMedium;
use dcentrald_thermal::supervisor::{SupervisorAction, ThermalReason};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};

type Trace = Vec<(u8, Option<u16>, bool)>;
fn ordinary() -> ThermalAction { ThermalAction::SetFanPwm(20) }
fn observe(case: &str, trace: &Trace, outbox: bool, busy_entry: bool, tuner_handler: bool) {
    println!("THERMAL_ATM_ADVERSARIAL_OBSERVATION {}", serde_json::json!({
        "case":case, "trace":trace, "queue_capacity":64,
        "production_outbox_used":outbox, "production_busy_entry_used":busy_entry,
        "production_tuner_handler_used":tuner_handler, "hardware_completion_simulated":true,
        "whole_daemon_or_dispatcher_started":false, "physical_actuation_proven":false
    }));
}
fn fill(tx: &mpsc::Sender<FreqCommand>, count: usize) {
    for _ in 0..count {
        assert!(tx.try_send(FreqCommand::SetFrequencyLimit {
            chain_id:0xfe, max_freq_mhz:Some(333),
            source:FrequencyLimitSource::QuietMode, ack_tx:None,
        }).is_ok());
    }
}
fn drain_fillers(rx: &mut mpsc::Receiver<FreqCommand>, count: usize) {
    for _ in 0..count {
        assert!(matches!(rx.try_recv().expect("exact filler"),
            FreqCommand::SetFrequencyLimit {chain_id:0xfe,max_freq_mhz:Some(333),
                source:FrequencyLimitSource::QuietMode,ack_tx:None}));
    }
}
fn frame(rx: &mut mpsc::Receiver<FreqCommand>) -> FreqCommand {
    rx.try_recv().expect("one real outbox/tuner frame")
}
fn identity(cmd: &FreqCommand) -> (u8,Option<u16>) {
    match cmd {
        FreqCommand::SetFrequencyLimit {chain_id,max_freq_mhz,source:FrequencyLimitSource::AtmStep,..}
            => (*chain_id,*max_freq_mhz),
        _ => panic!("only the actual AtmStep frame is accepted"),
    }
}
fn consume(cmd: FreqCommand, busy: bool, trace: &mut Trace) {
    let (id,target)=identity(&cmd);
    match retain_frequency_command_unless_i2c_busy(cmd,||busy) {
        None => { assert!(busy); }
        Some(FreqCommand::SetFrequencyLimit {ack_tx,..}) => {
            assert!(!busy);
            // The actual nonbusy gate ran; the following hardware boundary is
            // deliberately softwareOk, exactly as in the prior genuine seam.
            if let Some(reply)=ack_tx { assert!(reply.send(Ok(())).is_ok()); }
        }
        _ => panic!("unexpected retained command"),
    }
    trace.push((id,target,busy));
}
fn tuner() -> (AutoTuner,mpsc::Sender<AutoTunerCommand>) {
    let mut tuner=AutoTuner::new(AutoTunerConfig::default(),500,"BM1387".into(),
        "pic16".into(),Arc::new(RwLock::new(PowerCalibration::default())));
    let (tx,rx)=mpsc::channel(4);tuner.set_command_receiver(rx);(tuner,tx)
}
async fn apply(tuner: &mut AutoTuner, tx: &mpsc::Sender<FreqCommand>,
    reply: oneshot::Receiver<AutoTunerCommandResult>) -> AutoTunerCommandResult {
    assert!(tokio::time::timeout(Duration::from_secs(2),tuner.tick_runtime_commands_for_test(tx))
        .await.expect("actual tuner helper deadline"));
    tokio::time::timeout(Duration::from_secs(2),reply).await
        .expect("actual handler acknowledgement deadline").expect("actual handler reply")
}
fn state() -> watch::Sender<dcentrald_api::MinerState> {
    let mut value=dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
    value.chains.push(dcentrald_api::ChainState {id:0,chips:1,frequency_mhz:250,
        voltage_mv:0,temp_c:60.0,temp_source:None,hashrate_ghs:0.0,errors:0,
        status:"AUTHORED software observer".into()});
    let (tx,_rx)=watch::channel(value);tx
}

#[tokio::test]
async fn delayed_medium_change_preserves_newer_floor_intent() {
    let (tx,mut rx)=mpsc::channel(64);let mut trace=Trace::new();
    let mut outbox=AtmStepOutbox::default();let mut policy=None;
    thermal_atm_profile_reset_tick(&mut policy,&[0],&tx,&mut outbox);
    outbox.flush(&tx,&ordinary());consume(frame(&mut rx),false,&mut trace);
    outbox.flush(&tx,&ordinary());assert_eq!(outbox.confirmed.map(|(_,v)|v),Some(None));
    let (mut tuner,commands)=tuner();let (ack,reply)=oneshot::channel();
    // This is the same constructor used by both production thermal call sites.
    assert!(commands.try_send(thermal_cooling_medium_change_command(CoolingMedium::Hydro,ack)).is_ok());
    // Do not drive the actual tuner receiver until the newer down is confirmed.
    let mut request=Some(SupervisorAction::RequestProfileStepDown {reason:ThermalReason::BoardHot});
    let mut last: Option<Instant>=None;let state=state();
    thermal_atm_profile_step_tick(&mut request,&ordinary(),&mut policy,&mut last,
        Duration::from_secs(30),&state,&[0],600,50,200,&tx,&mut outbox);
    assert_eq!(policy,Some(200));outbox.flush(&tx,&ordinary());
    consume(frame(&mut rx),false,&mut trace);outbox.flush(&tx,&ordinary());
    assert_eq!(outbox.confirmed.map(|(_,v)|v),Some(Some(200)));
    let result=apply(&mut tuner,&tx,reply).await;
    assert!(result.applied_runtime && matches!(result.status,AutoTunerCommandStatus::Applied));
    let delayed=rx.try_recv().ok();
    if let Some(ref cmd)=delayed { let (id,target)=identity(cmd);trace.push((id,target,false)); }
    observe("delayed-medium-new-floor",&trace,true,true,true);
    assert!(delayed.is_none(),"older medium transition must not enqueue a clear over newer floor intent");
}

#[test]
fn failed_low_chain_does_not_starve_higher_chain() {
    let (tx,mut rx)=mpsc::channel(64);let mut trace=Trace::new();
    let mut outbox=AtmStepOutbox::default();outbox.stage(&[19,3],Some(200));
    let mut higher=false;
    for _ in 0..2 {
        fill(&tx,63);outbox.flush(&tx,&ordinary());drain_fillers(&mut rx,63);
        let cmd=frame(&mut rx);let (id,target)=identity(&cmd);assert_eq!(target,Some(200));
        // Authored timing makes each lower-ID arrival meet the actual busy
        // gate. This is not a claim that physical I2C busy is per-chain.
        consume(cmd,id==3,&mut trace);
        if id==19 { higher=true;break; }
        assert_eq!(id,3);assert!(rx.try_recv().is_err());
    }
    observe("partial-capacity-low-busy",&trace,true,true,false);
    assert!(higher,"higher chain must get a turn after the lower chain was actually enqueued");
}

#[test]
fn full_queue_retains_intent_without_duplicate() {
    let (tx,mut rx)=mpsc::channel(64);let mut trace=Trace::new();
    let mut outbox=AtmStepOutbox::default();outbox.stage(&[3],Some(200));
    fill(&tx,64);outbox.flush(&tx,&ordinary());
    assert!(outbox.confirmed.is_none() && outbox.chains[&3].reply.is_none());
    assert!(outbox.chains[&3].conservative_ceiling.is_none());
    drain_fillers(&mut rx,64);outbox.flush(&tx,&ordinary());
    consume(frame(&mut rx),false,&mut trace);outbox.flush(&tx,&ordinary());
    assert_eq!(outbox.confirmed.map(|(_,v)|v),Some(Some(200)));
    assert!(rx.try_recv().is_err());observe("full-control",&trace,true,true,false);
}

#[tokio::test]
async fn legacy_medium_change_retains_clear_contract() {
    let (tx,mut rx)=mpsc::channel(64);let mut trace=Trace::new();
    let (mut tuner,commands)=tuner();let (ack,reply)=oneshot::channel();
    assert!(commands.try_send(AutoTunerCommand::CoolingMediumChanged {medium:CoolingMedium::Hydro,ack_tx:ack}).is_ok());
    let result=apply(&mut tuner,&tx,reply).await;assert!(result.applied_runtime);
    let cmd=frame(&mut rx);assert_eq!(identity(&cmd),(0xff,None));
    assert!(matches!(&cmd,FreqCommand::SetFrequencyLimit {ack_tx:None,..}));
    consume(cmd,false,&mut trace);assert!(rx.try_recv().is_err());observe("legacy-clear-control",&trace,false,true,true);
}

#[tokio::test]
async fn reset_without_newer_intent_is_still_delivered() {
    let (tx,mut rx)=mpsc::channel(64);let mut trace=Trace::new();
    let mut outbox=AtmStepOutbox::default();let mut policy=None;
    thermal_atm_profile_reset_tick(&mut policy,&[0],&tx,&mut outbox);
    outbox.flush(&tx,&ordinary());let cmd=frame(&mut rx);assert_eq!(identity(&cmd),(0,None));
    consume(cmd,false,&mut trace);outbox.flush(&tx,&ordinary());
    assert_eq!(outbox.confirmed.map(|(_,v)|v),Some(None));
    let (mut tuner,commands)=tuner();let (ack,reply)=oneshot::channel();
    assert!(commands.try_send(thermal_cooling_medium_change_command(CoolingMedium::Hydro,ack)).is_ok());
    assert!(apply(&mut tuner,&tx,reply).await.applied_runtime);
    // Baseline may emit its historical duplicate clear. Either way the real
    // producer clear is already observed and must never be removed by the fix.
    if let Ok(cmd)=rx.try_recv() { assert_eq!(identity(&cmd),(0xff,None));consume(cmd,false,&mut trace); }
    assert!(rx.try_recv().is_err());observe("reset-delivery-control",&trace,true,true,true);
}

#[test]
fn sparse_higher_chain_progresses_after_lower_success() {
    let (tx,mut rx)=mpsc::channel(64);let mut trace=Trace::new();
    let mut outbox=AtmStepOutbox::default();outbox.stage(&[19,3],Some(200));
    fill(&tx,63);outbox.flush(&tx,&ordinary());drain_fillers(&mut rx,63);
    let cmd=frame(&mut rx);assert_eq!(identity(&cmd),(3,Some(200)));consume(cmd,false,&mut trace);
    fill(&tx,63);outbox.flush(&tx,&ordinary());drain_fillers(&mut rx,63);
    let cmd=frame(&mut rx);assert_eq!(identity(&cmd),(19,Some(200)));consume(cmd,false,&mut trace);
    outbox.flush(&tx,&ordinary());assert_eq!(outbox.confirmed.map(|(_,v)|v),Some(Some(200)));
    assert!(rx.try_recv().is_err());observe("sparse-success-control",&trace,true,true,false);
}

#[test]
fn stale_local_ack_cannot_confirm_replacement() {
    let (tx,mut rx)=mpsc::channel(64);let mut outbox=AtmStepOutbox::default();let mut trace=Trace::new();
    outbox.stage(&[3],Some(200));outbox.flush(&tx,&ordinary());
    let old_cmd=frame(&mut rx);let (id,target)=identity(&old_cmd);assert_eq!((id,target),(3,Some(200)));trace.push((id,target,false));
    let old=match old_cmd {FreqCommand::SetFrequencyLimit {ack_tx:Some(ack),..}=>ack,_=>panic!("old reply")};
    outbox.stage(&[3],None);outbox.flush(&tx,&ordinary());
    let new_cmd=frame(&mut rx);let (id,target)=identity(&new_cmd);assert_eq!((id,target),(3,None));trace.push((id,target,false));
    let new=match new_cmd {FreqCommand::SetFrequencyLimit {ack_tx:Some(ack),..}=>ack,_=>panic!("new reply")};
    assert!(old.send(Ok(())).is_err());outbox.flush(&tx,&ordinary());assert!(outbox.confirmed.is_none());
    assert!(new.send(Ok(())).is_ok());outbox.flush(&tx,&ordinary());
    assert_eq!(outbox.confirmed.map(|(_,v)|v),Some(None));assert!(rx.try_recv().is_err());
    observe("stale-local-ack-control",&trace,true,false,false);
}

#[tokio::test]
async fn unchanged_thermal_medium_is_idempotent() {
    let (tx,mut rx)=mpsc::channel(64);let mut outbox=AtmStepOutbox::default();let mut policy=None;let mut trace=Trace::new();
    thermal_atm_profile_reset_tick(&mut policy,&[0],&tx,&mut outbox);
    outbox.flush(&tx,&ordinary());consume(frame(&mut rx),false,&mut trace);outbox.flush(&tx,&ordinary());
    let (mut tuner,commands)=tuner();let (ack,reply)=oneshot::channel();
    assert!(commands.try_send(thermal_cooling_medium_change_command(CoolingMedium::Air,ack)).is_ok());
    let result=apply(&mut tuner,&tx,reply).await;
    assert!(!result.applied_runtime && matches!(result.status,AutoTunerCommandStatus::Applied));
    assert!(rx.try_recv().is_err());observe("unchanged-medium-control",&trace,true,true,true);
}
