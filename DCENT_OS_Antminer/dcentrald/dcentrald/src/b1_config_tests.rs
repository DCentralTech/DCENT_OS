//! Load and validate the exact shipped profile before using the pool predicate.
//! These cases exercise configuration only. They create no hardware owner.
use crate::config::DcentraldConfig;
use std::fs;
use std::io::Write;

#[test]
fn enabled_unconfigured_c43_loads_exact_profile() {
    let mut table: toml::Table = toml::from_str(include_str!(
        "../../configs/beta/am1-s9se-baked-default.toml"
    )).unwrap();
    table.get_mut("mining").unwrap().as_table_mut().unwrap()
        .insert("enabled".into(), toml::Value::Boolean(true));
    let path = std::env::temp_dir().join(format!("b1-c43-{}-profile.toml", std::process::id()));
    let mut file = fs::File::create_new(&path).unwrap();
    file.write_all(toml::to_string(&table).unwrap().as_bytes()).unwrap();
    drop(file);
    let loaded = DcentraldConfig::load(path.to_str().unwrap());
    fs::remove_file(path).unwrap();
    assert!(loaded.is_ok(), "enabled empty-pool S9SE must load its own profile: {:#?}", loaded.err());
    let mut profile = loaded.unwrap();
    assert_eq!(profile.mining.model.as_deref(), Some("s9se"));
    assert_eq!((profile.mining.frequency_mhz, profile.mining.voltage_mv), (100, 8500));
    assert!(profile.mining.enabled && profile.mining.version_rolling);
    assert!(!profile.mining_start_enabled());
    profile.pool.url = "stratum+tcp://pool.invalid:3333".into();
    assert!(!profile.mining_start_enabled());
    assert!(profile.validate().is_err(), "incomplete active pool declaration");
    profile.pool.worker = "b1.synthetic".into();
    assert!(profile.validate().is_ok() && profile.mining_start_enabled());
}

#[test]
fn published_am1_profiles_keep_pool_only_start_and_model_settings() {
    for (model, frequency, voltage, rolling) in [
        ("s9se", 100, 8500, true), ("s9k", 100, 8500, true),
        ("s15", 100, 18000, false), ("t15", 100, 18000, false),
        ("s9", 500, 9100, true), ("s9i", 500, 9100, true), ("s9j", 500, 9100, true),
    ] {
        let path = format!("{}/../configs/beta/am1-{model}-baked-default.toml", env!("CARGO_MANIFEST_DIR"));
        let mut cfg = DcentraldConfig::load(&path).unwrap();
        assert_eq!(cfg.mining.model.as_deref(), Some(model));
        assert!(cfg.mining.enabled, "A7 mining intent missing from {model}");
        assert!(cfg.pool.url.is_empty() && cfg.pool.worker.is_empty());
        assert!(!cfg.mining_start_enabled());
        assert_eq!((cfg.mining.frequency_mhz, cfg.mining.voltage_mv), (frequency, voltage));
        assert_eq!(cfg.mining.version_rolling, rolling);
        assert!(cfg.watchdog.enabled && cfg.thermal.fan_max_pwm <= 30);
        cfg.pool.url = "stratum+tcp://pool.invalid:3333".into();
        cfg.pool.worker = "b1.synthetic".into();
        assert!(cfg.validate().is_ok() && cfg.mining_start_enabled());
    }
}
