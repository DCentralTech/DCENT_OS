//! Reference replay of the shipping demo. Run in the offline broker namespace.
#![cfg(all(feature = "demo", not(feature = "mdns")))]

use serde_json::Value;
use std::{fs, path::PathBuf, process::Command, time::SystemTime};

struct Output(PathBuf);

impl Drop for Output {
    fn drop(&mut self) {
        // The demo only writes ordinary files under this newly created directory.
        fs::remove_dir_all(&self.0).expect("dispose of simulated enrollment state");
    }
}

#[test]
fn reference_fifty() {
    let nonce = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
    let out = Output(std::env::temp_dir().join(format!("fleet-{}-{nonce}", std::process::id())));
    fs::create_dir(&out.0).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_dcent-fleet-demo"))
        .arg("--out").arg(&out.0).args(["--nodes", "50"]).output().unwrap();
    assert!(result.status.success(), "demo failed with {}", result.status);
    let read = |name: &str| -> Value {
        serde_json::from_slice(&fs::read(out.0.join(name)).unwrap()).unwrap()
    };
    let summary = read("summary.json");
    assert_eq!(summary["all_passed"], true);
    assert_eq!(summary["nodes"], 50);
    let egress = read("egress.json");
    assert_eq!(egress["sim_outbound_tcp_dials"], 0);
    assert!(egress["forbidden_attempts"].as_array().unwrap().is_empty());
    let drill = read("curtailment-drill.json");
    let devices = drill["sleep"]["per_device_sleeping_s"].as_object().unwrap();
    assert_eq!(devices.len(), 50);
    for duration in devices.values() {
        assert!(duration.as_f64().unwrap() >= 0.0);
    }
    let scratch = out.0.clone();
    drop(out);
    assert!(!scratch.try_exists().unwrap(), "fixture output survived disposal");
    println!("B10-CLEANUP deleted=true multicast=false");
    println!("B10-FLEET {}", serde_json::json!({"nodes": devices, "forbidden_attempts": 0, "outbound_tcp_dials": 0}));
}

#[path = "b10_fixtures/family_device.rs"]
mod family_device;

use dcent_fleet_controller::{
    push, push_once::Delivery, AlertEngine, ControllerConfig, FleetController, OperatorSigner,
    PushSemantics, SignedConfigPush, WebhookSink,
};
use family_device::FamilyDevice;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Barrier};

fn workspace() -> Output {
    let nonce = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
    let root = Output(std::env::temp_dir().join(format!("b10-push-{}-{nonce}", std::process::id())));
    fs::create_dir(&root.0).unwrap();
    root
}

fn signer(root: &Path) -> OperatorSigner {
    // Ephemeral fixture-only identity. The path is unique to this run; no private material is persisted.
    OperatorSigner::from_seed(Sha256::digest(root.as_os_str().as_encoded_bytes()).into())
}

fn start(root: &Path) -> FleetController {
    FleetController::start(
        ControllerConfig { inventory_path: Some(root.join("inventory.jsonl")), intake_port: 0, alert_webhook_url: None },
        signer(root),
        AlertEngine { rules: Vec::new(), sink: WebhookSink::from_url("http://127.0.0.1:1/unused").unwrap() },
    ).unwrap()
}

fn label(controller: &FleetController, targets: &[&str], name: &str) -> SignedConfigPush {
    controller.compose_signed_push(push::safe_payload(targets, PushSemantics::Merge,
        BTreeMap::from([("display_label".to_owned(), serde_json::json!(name))]))).unwrap()
}

#[test]
fn controller_retry_is_idempotent() {
    let root = workspace();
    let c = start(&root.0);
    let d = FamilyDevice::serve(&root.0, "antminer", "am1-s9", signer(&root.0).public_key_hex(), false, true);
    d.announce(&c);
    let envelope = label(&c, &["am1-s9"], "north");
    assert_eq!(c.push_once(&root.0, "op-1", "antminer", &envelope).unwrap(), Delivery::Unconfirmed);
    assert_eq!(d.effects(), ["north"]);
    drop(c);
    let recovered = start(&root.0);
    assert_eq!(recovered.push_once(&root.0, "op-1", "antminer", &envelope).unwrap(), Delivery::Unconfirmed);
    assert_eq!(d.requests(), 1, "lost acknowledgement must not authorize a second POST");
    let conflicting = label(&recovered, &["am1-s9"], "south");
    assert!(recovered.push_once(&root.0, "op-1", "antminer", &conflicting).is_err());
    assert_eq!(d.effects(), ["north"]);

    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let attempt = || {
            barrier.wait();
            recovered.push_once(&root.0, "op-2", "antminer", &conflicting).unwrap()
        };
        let left = scope.spawn(attempt);
        let right = scope.spawn(attempt);
        let responses = [left.join().unwrap(), right.join().unwrap()];
        assert!(responses.contains(&Delivery::Response(200)));
    });
    assert_eq!(recovered.push_once(&root.0, "op-2", "antminer", &conflicting).unwrap(), Delivery::Response(200));
    assert_eq!(d.requests(), 2);
    assert_eq!(d.effects(), ["north", "south"]);
    // The unjournaled v1 API still performs one delivery per caller invocation.
    for _ in 0..2 {
        assert!(recovered.push("am1-s9", &envelope)[0].accepted);
    }
    assert_eq!(d.effects(), ["north", "south", "north", "north"]);
    println!("B10-RETRY {{\"lost_reply_posts\":1,\"lost_reply_commits\":1,\"recovered\":\"unconfirmed\",\"concurrent_operation_commits\":1,\"two_legacy_invocations_committed\":2}}");
}

#[test]
fn four_family_cohort() {
    let root = workspace();
    let c = start(&root.0);
    let owner = signer(&root.0);
    let key = owner.public_key_hex();
    let ant = FamilyDevice::serve(&root.0, "ant", "am1-s9", key, false, false);
    let avalon = FamilyDevice::serve(&root.0, "avalon", "avalon-nano3s", key, true, false);
    let offline = FamilyDevice::serve(&root.0, "esp", "bitaxe-ultra", key, false, false);
    let other_owner = signer(&root.0.join("different-fixture-owner"));
    let wm = FamilyDevice::serve(&root.0, "wm", "whatsminer-m60s", other_owner.public_key_hex(), false, false);
    for d in [&ant, &avalon, &offline, &wm] {
        d.announce(&c);
    }
    drop(offline);
    let envelope = label(&c, &["am1-s9","avalon-nano3s","bitaxe-ultra","whatsminer-m60s"], "north");
    assert_eq!(c.push_once(&root.0, "a", "ant", &envelope).unwrap(), Delivery::Response(200));
    assert!(c.push_once(&root.0, "a", "avalon", &envelope).is_err(), "different device must not reuse operation ID");
    assert_eq!(avalon.requests(), 0);
    assert_eq!(c.push_once(&root.0, "b", "avalon", &envelope).unwrap(), Delivery::Response(405));
    assert_eq!(c.push_once(&root.0, "c", "esp", &envelope).unwrap(), Delivery::Unconfirmed);
    assert_eq!(c.push_once(&root.0, "d", "wm", &envelope).unwrap(), Delivery::Response(401));
    let esp = FamilyDevice::serve(&root.0, "esp", "bitaxe-ultra", key, false, false);
    esp.announce(&c);
    assert_eq!(c.push_once(&root.0, "c", "esp", &envelope).unwrap(), Delivery::Unconfirmed);
    assert_eq!(esp.requests(), 0);
    // The fixture knows no device was running at the first attempt. The controller only knows
    // "unconfirmed". Simulate a separately authorized new operation after that reconciliation.
    assert_eq!(c.push_once(&root.0, "confirmed-new-intent", "esp", &envelope).unwrap(), Delivery::Response(200));
    assert_eq!(ant.effects(), ["north"]);
    assert!(avalon.effects().is_empty());
    assert_eq!(esp.effects(), ["north"]);
    assert!(wm.effects().is_empty());
    println!("B10-COHORT {{\"antminer\":{{\"status\":200,\"commits\":1}},\"avalon\":{{\"status\":405,\"commits\":0}},\"esp\":{{\"same_id_retry_posts\":0,\"new_operation_commits\":1}},\"whatsminer\":{{\"status\":401,\"commits\":0}}}}");
}
