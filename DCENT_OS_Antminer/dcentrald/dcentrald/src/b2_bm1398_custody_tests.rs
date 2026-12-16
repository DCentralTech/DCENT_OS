// Wire-level FU-76 regression. Uses the real watcher, command adapters and
// serialized PIC service. The outer power/fan observations are modeled.
use super::*;
use dcentrald_common::s19_bm1398_runtime::executor::{Bm1398RuntimeAction, Bm1398RuntimeIo};
use dcentrald_hal::platform::am2_bm1398::simulation::{Rig, WireFault};
use dcentrald_hal::platform::sim::SimBm1398WireFault;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct IntermittentCustody {
    samples: AtomicUsize,
    actions: Mutex<Vec<&'static str>>,
}

impl Am2Bm1398Custody for IntermittentCustody {
    async fn start(&self, chains: &[u8]) -> Result<(), String> {
        assert_eq!(chains, [0, 1, 2]);
        Ok(())
    }
    async fn check_health(&self) -> Result<(), String> {
        match self.samples.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(()),
            1 => Err("simulated missing temperature sample".into()),
            _ => Err("thermal cutoff".into()),
        }
    }
    async fn hash_power(&self, _: bool) -> Result<(), String> {
        panic!("watcher test has no energizing action");
    }
    async fn chain_reset(&self, _: u8, _: bool) -> Result<(), String> {
        panic!("watcher test has no reset action");
    }
    async fn terminal_power_off(&self) -> Result<(), String> {
        self.actions.lock().unwrap().push("cut");
        Ok(())
    }
    async fn stop(&self) -> Result<(), String> {
        self.actions.lock().unwrap().push("stop");
        Ok(())
    }
}

#[tokio::test]
async fn sustaining_custody_services_registered_pic_then_cuts() {
    let profile = platform::Bm1398Platform::S19Pro;
    let (_, chains) = adapter_chain_handles(profile, SimBm1398WireFault::None);
    let mut rig = Rig::new(vec![vec![0; 256]; 3], WireFault::None).unwrap();
    let custody = Arc::new(IntermittentCustody::default());
    let mut adapter = rig.open_adapter(
        profile.board_target(), chains, custody.clone(),
        Am2Bm1398BoardKind::from_board_target(profile.board_target()).unwrap(),
    ).unwrap();
    adapter.execute(&Bm1398RuntimeAction::StartCustody { chains: vec![0, 1, 2] }).await.unwrap();
    for chain in 0..3 {
        adapter.execute(&Bm1398RuntimeAction::MaintainPicHeartbeat { chain }).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        while !custody.actions.lock().unwrap().contains(&"stop") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.expect("terminal sample must cut before stopping");
    adapter.execute(&Bm1398RuntimeAction::StopCustody).await.unwrap();
    let wire = rig.snapshot();
    assert_eq!(custody.samples.load(Ordering::SeqCst), 3);
    assert_eq!(*custody.actions.lock().unwrap(), ["cut", "stop"]);
    assert_eq!(wire.heartbeats, [2; 3]);
    assert_eq!(wire.frames.len(), 6);
    for (i, (address, frame)) in wire.frames.iter().enumerate() {
        assert_eq!(*address, 0x20 + (i % 3) as u8);
        assert_eq!(frame, &[0x55, 0xaa, 4, 0x16, 0, 0x1a]);
    }
    rig.close(std::time::Instant::now() + Duration::from_secs(2)).unwrap();
}
