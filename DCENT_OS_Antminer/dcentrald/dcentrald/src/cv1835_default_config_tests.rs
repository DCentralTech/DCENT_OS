//! WP-24d owner hook for the actual first-party CV package defaults.
use super::DcentraldConfig;
use std::{fs, path::Path};

#[test]
fn cv1835_shipped_defaults_idle_then_saved_pool_starts() {
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let location = std::env::temp_dir().join(format!(
        "cv1835-config-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&location).unwrap();
    let root = Scratch(location);
    let identity = root.0.join("identity");
    fs::create_dir(&identity).unwrap();
    fs::write(identity.join("board_target"), b"cv1835-s19jpro-bhb42601\n").unwrap();
    let path = root.0.join("data.toml");
    let template =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/cv1835_release/defaults.toml");
    fs::copy(template, &path).unwrap();
    let location = path.to_str().unwrap();
    let fresh = DcentraldConfig::load_with_board_identity(location, &identity)
        .expect("the shipped config must pass the normal loader with an empty pool");
    assert!(fresh.mining.enabled);
    assert!(!fresh.has_configured_pool());
    assert!(!fresh.mining_start_enabled());
    assert_eq!(fresh.thermal.fan_max_pwm, 30);
    assert!(!fresh.autotuner.enabled);
    let mut configured = fresh;
    configured.pool.url = "stratum+tcp://pool.invalid:3333".into();
    configured.pool.worker = "modeled-worker".into();
    configured.save(location).unwrap();
    let restarted = DcentraldConfig::load_with_board_identity(location, &identity).unwrap();
    assert!(restarted.mining.enabled && restarted.mining_start_enabled());
    assert_eq!(restarted.pool.worker, "modeled-worker");
}
