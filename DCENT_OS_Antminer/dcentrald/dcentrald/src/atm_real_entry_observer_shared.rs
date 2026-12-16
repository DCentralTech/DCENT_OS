// Shared observer fixtures only. No copied producer/consumer decision logic.
// These execute callable production segments, not whole daemon startup/HAL.
use dcentrald_autotuner::FrequencyLimitSource;
use dcentrald_thermal::supervisor::{SupervisorAction, ThermalReason};
use crate::work_dispatcher::retain_frequency_command_unless_i2c_busy;

#[derive(Clone,Copy)]
enum Tick { Down, MatureDown, Up, Reset, Quiet }
struct TickRequest { tick: Tick, reply: oneshot::Sender<(Option<u16>,bool)> }

async fn tick(tx: &mpsc::Sender<TickRequest>, value: Tick) -> std::result::Result<(Option<u16>,bool),String> {
    let (reply,answer)=oneshot::channel();
    tokio::time::timeout(Duration::from_secs(2),tx.send(TickRequest {tick:value,reply})).await
        .map_err(|_| "producer control send deadline".to_string())?
        .map_err(|_| "producer control receiver closed".to_string())?;
    tokio::time::timeout(Duration::from_secs(2),answer).await
        .map_err(|_| "producer observation deadline".to_string())?
        .map_err(|_| "producer observation reply dropped".to_string())
}

fn fill(tx: &mpsc::Sender<FreqCommand>, count: usize) -> std::result::Result<(),String> {
    for _ in 0..count {
        tx.try_send(FreqCommand::SetFrequencyLimit {chain_id:0xfe,max_freq_mhz:Some(333),source:FrequencyLimitSource::QuietMode,ack_tx:None})
            .map_err(|_| "unable to author exact full64 fixture".to_string())?;
    }
    Ok(())
}
fn drain(rx: &mut mpsc::Receiver<FreqCommand>, count: usize) -> std::result::Result<(),String> {
    for _ in 0..count {
        match rx.try_recv().map_err(|_| "filler absent".to_string())? {
            FreqCommand::SetFrequencyLimit {chain_id:0xfe,max_freq_mhz:Some(333),source:FrequencyLimitSource::QuietMode,ack_tx:None} => {}
            _ => return Err("non-filler appeared before capacity recovery".to_string()),
        }
    }
    Ok(())
}

// The actual production busy gate executes. Only the nonbusy hardware/apply
// boundary is replaced with a software Ok; no PLL/readback claim follows.
fn consume(rx: &mut mpsc::Receiver<FreqCommand>, busy: bool) -> std::result::Result<Option<(Option<u16>,bool,bool)>,String> {
    let command=match rx.try_recv() {
        Ok(command)=>command,
        Err(mpsc::error::TryRecvError::Empty)=>return Ok(None),
        Err(_)=>return Err("frequency receiver disconnected".to_string()),
    };
    let (target,has_ack)=match &command {
        FreqCommand::SetFrequencyLimit {chain_id:0,max_freq_mhz,source:FrequencyLimitSource::AtmStep,ack_tx} => (*max_freq_mhz,ack_tx.is_some()),
        _=>return Err("unexpected production command in observer".to_string()),
    };
    let retained=retain_frequency_command_unless_i2c_busy(command,||busy);
    let rejected=retained.is_none();
    if let Some(FreqCommand::SetFrequencyLimit {ack_tx:Some(reply),..})=retained {
        reply.send(Ok(())).map_err(|_| "live software completion receiver absent".to_string())?;
    }
    if rejected!=busy {return Err("actual consumer busy-gate disposition mismatch".to_string());}
    Ok(Some((target,has_ack,rejected)))
}

#[derive(Clone,Copy)]
enum Case { FloorFull, ClearFull, BusyReject, FreeDown, FreeClear, NoRequest, NonFpgaGate }
impl Case {
    fn name(self)->&'static str {match self {
        Self::FloorFull=>"floor-full64",Self::ClearFull=>"clear-full64",Self::BusyReject=>"consumer-busy",
        Self::FreeDown=>"free-down",Self::FreeClear=>"free-clear",Self::NoRequest=>"no-request",Self::NonFpgaGate=>"non-FPGA-gate",
    }}
}

async fn observe(case: Case)->serde_json::Value {
    let (freq_tx,mut freq_rx)=mpsc::channel::<FreqCommand>(64);
    let (control_tx,mut control_rx)=mpsc::channel::<TickRequest>(8);
    let actor_tx=freq_tx.clone();
    let mut actor=tokio::spawn(async move {
        let mut producer=Producer::default();
        let mut state=dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        state.chains.push(dcentrald_api::ChainState {id:0,chips:1,frequency_mhz:250,voltage_mv:0,temp_c:60.0,temp_source:None,hashrate_ghs:0.0,errors:0,status:"AUTHORED observer".to_string()});
        let (state_tx,_state_rx)=watch::channel(state);
        while let Some(message)=control_rx.recv().await {
            let mut request=match message.tick {
                Tick::Down|Tick::MatureDown=>Some(SupervisorAction::RequestProfileStepDown {reason:ThermalReason::BoardHot}),
                Tick::Up=>Some(SupervisorAction::RequestProfileStepUp),
                Tick::Reset|Tick::Quiet=>None,
            };
            if matches!(message.tick,Tick::MatureDown) {producer.mature_timestamp();}
            if matches!(message.tick,Tick::Reset) {producer.reset(&[0],&actor_tx);}
            else {producer.step(&mut request,&state_tx,&[0],&actor_tx);}
            producer.flush(&actor_tx);
            let _=message.reply.send((producer.ceiling,producer.last.is_some()));
        }
    });
    let mut errors=Vec::<String>::new();let mut before=None;let mut after=None;
    let mut timestamp_after_first=false;let mut delivered=None;let mut busy_frame=None;let mut gate_callback_calls=0;
    let outcome:std::result::Result<(),String>=async {
        match case {
            Case::FloorFull=>{
                fill(&freq_tx,64)?;
                let observation=tick(&control_tx,Tick::Down).await?;before=observation.0;timestamp_after_first=observation.1;
                drain(&mut freq_rx,64)?;
                after=tick(&control_tx,Tick::MatureDown).await?.0;
                delivered=consume(&mut freq_rx,false)?;
            }
            Case::ClearFull=>{
                tick(&control_tx,Tick::Down).await?;
                consume(&mut freq_rx,false)?.ok_or_else(||"initial free down absent".to_string())?;
                tick(&control_tx,Tick::Quiet).await?;
                fill(&freq_tx,64)?;before=tick(&control_tx,Tick::Reset).await?.0;
                drain(&mut freq_rx,64)?;
                after=tick(&control_tx,Tick::Up).await?.0;
                delivered=consume(&mut freq_rx,false)?;
            }
            Case::BusyReject=>{
                let observation=tick(&control_tx,Tick::Down).await?;before=observation.0;timestamp_after_first=observation.1;
                busy_frame=consume(&mut freq_rx,true)?;
                if !busy_frame.is_some_and(|(target,_,rejected)|target==Some(200)&&rejected) {return Err("real busy gate did not reject initial200 frame".into());}
                after=tick(&control_tx,Tick::MatureDown).await?.0;
                delivered=consume(&mut freq_rx,false)?;
            }
            Case::FreeDown=>{
                let observation=tick(&control_tx,Tick::Down).await?;before=observation.0;timestamp_after_first=observation.1;
                delivered=consume(&mut freq_rx,false)?;
            }
            Case::FreeClear=>{
                tick(&control_tx,Tick::Down).await?;consume(&mut freq_rx,false)?.ok_or_else(||"free setup down absent".to_string())?;
                tick(&control_tx,Tick::Quiet).await?;after=tick(&control_tx,Tick::Reset).await?.0;
                delivered=consume(&mut freq_rx,false)?;
            }
            Case::NoRequest=>{
                before=tick(&control_tx,Tick::Quiet).await?.0;delivered=consume(&mut freq_rx,false)?;
            }
            Case::NonFpgaGate=>{
                tick(&control_tx,Tick::Quiet).await?;
                let (ack,_rx)=oneshot::channel();
                let command=retain_frequency_command_unless_i2c_busy(FreqCommand::Barrier {ack_tx:ack},||{gate_callback_calls+=1;true});
                if !matches!(command,Some(FreqCommand::Barrier {..})) {return Err("non-FPGA command was discarded".into());}
            }
        }
        // Current candidate replies are consumed by a quiet tick before stop;
        // baseline quiet is the real unchanged no-request production path.
        tick(&control_tx,Tick::Quiet).await?;
        Ok(())
    }.await;
    if let Err(error)=outcome {errors.push(error);}
    // Always close the one control sender and join the only fixture task
    // before test assertions. An abort is failed cleanup, never success.
    drop(control_tx);let mut joined=false;let mut abort_used=false;
    match tokio::time::timeout(Duration::from_secs(3),&mut actor).await {
        Ok(Ok(()))=>joined=true,
        Ok(Err(error))=>errors.push(format!("producer actor join: {error}")),
        Err(_)=>{abort_used=true;actor.abort();let _=actor.await;errors.push("producer actor required abort after bound".into());}
    }
    let unexpected=match freq_rx.try_recv() {Err(mpsc::error::TryRecvError::Empty)=>false,Err(mpsc::error::TryRecvError::Disconnected)=>false,Ok(_)=>true};
    if unexpected {errors.push("unexpected extra frequency frame after final observation".into());}
    let report=serde_json::json!({"case":case.name(),"errors":errors,"before_policy":before,"after_policy":after,"timestamp_after_first":timestamp_after_first,"delivered":delivered,"busy_frame":busy_frame,"gate_callback_calls":gate_callback_calls,"producer_task_joined_naturally":joined,"abort_used":abort_used,"queue_capacity":64,"production_entries_called":true,"whole_daemon_startup_executed":false,"nonbusy_hardware_completion_simulated":true,"physical_actuation_proven":false});
    println!("THERMAL_ATM_REAL_ENTRY_OBSERVATION {}",report);report
}

fn clean(report:&serde_json::Value) {
    assert_eq!(report["errors"],serde_json::json!([]),"observer infrastructure or natural join failed");
    assert_eq!(report["producer_task_joined_naturally"],true);
    assert_eq!(report["abort_used"],false);
}
#[tokio::test]
async fn floor200_is_delivered_after_real_full64_capacity_recovers() {
    let report=observe(Case::FloorFull).await;clean(&report);
    assert_eq!(report["before_policy"],200);assert_eq!(report["after_policy"],200);assert_eq!(report["timestamp_after_first"],true);
    assert_eq!(report["delivered"][0],200,"floor200 intent must survive real full64 queue recovery");
}
#[tokio::test]
async fn edge_clear_is_delivered_after_real_full64_capacity_recovers() {
    let report=observe(Case::ClearFull).await;clean(&report);
    assert!(report["before_policy"].is_null()&&report["after_policy"].is_null());
    assert!(report["delivered"].is_array(),"tier2 clear intent must survive real full64 queue recovery");
    assert!(report["delivered"][0].is_null());
}
#[tokio::test]
async fn real_consumer_busy_rejection_is_retried_after_bus_recovery() {
    let report=observe(Case::BusyReject).await;clean(&report);
    assert_eq!(report["before_policy"],200);assert_eq!(report["after_policy"],200);assert_eq!(report["busy_frame"][2],true);
    assert_eq!(report["delivered"][0],200,"real consumer busy rejection must not lose floor200 intent");
}
#[tokio::test]
async fn free_down_retains_existing_delivery_behavior() {
    let report=observe(Case::FreeDown).await;clean(&report);assert_eq!(report["before_policy"],200);assert_eq!(report["delivered"][0],200);assert_eq!(report["timestamp_after_first"],true);
}
#[tokio::test]
async fn free_clear_retains_existing_delivery_behavior() {
    let report=observe(Case::FreeClear).await;clean(&report);assert!(report["after_policy"].is_null());assert!(report["delivered"].is_array()&&report["delivered"][0].is_null());
}
#[tokio::test]
async fn no_request_retains_empty_delivery_behavior() {
    let report=observe(Case::NoRequest).await;clean(&report);assert!(report["before_policy"].is_null()&&report["delivered"].is_null());
}
#[tokio::test]
async fn non_fpga_command_retains_lazy_busy_gate_behavior() {
    let report=observe(Case::NonFpgaGate).await;clean(&report);assert_eq!(report["gate_callback_calls"],0);
}
