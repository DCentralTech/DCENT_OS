//! Ordinary fixture I/O through the executable diagnostic's real consumer.
//! No real sysfs, PWM, exported channel, miner, SDK or vendor fixture is used.
use super::*;
use std::collections::BTreeMap;
use std::os::unix::fs::symlink;
use std::sync::atomic::AtomicUsize;
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture { root: PathBuf }
impl Fixture {
    fn new() -> Self {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("dcent-cv-fan-{}-{unique}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&root).unwrap();
        let tree = root.join("firmware/devicetree/base");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("#address-cells"), 2u32.to_be_bytes()).unwrap();
        fs::write(tree.join("#size-cells"), 2u32.to_be_bytes()).unwrap();
        fs::create_dir_all(root.join("class/pwm")).unwrap();
        for (name, chip, address) in [("output", "pwmchip8", OUTPUT_RESOURCE), ("capture", "pwmchip12", CAPTURE_RESOURCE)] {
            let provider = root.join("devices").join(name);
            let node = tree.join(format!("pwm@{address:x}"));
            fs::create_dir_all(provider.join("device")).unwrap();
            fs::create_dir(&node).unwrap();
            fs::write(node.join("compatible"), b"cvitek,cvi-pwm\0").unwrap();
            let mut reg = address.to_be_bytes().to_vec();
            reg.extend(4096u64.to_be_bytes());
            fs::write(node.join("reg"), reg).unwrap();
            fs::write(provider.join("npwm"), b"4\n").unwrap();
            symlink(&node, provider.join("device/of_node")).unwrap();
            symlink(Path::new("../../devices").join(name), root.join("class/pwm").join(chip)).unwrap();
        }
        for channel in 0..2 {
            let path = root.join(format!("devices/output/pwm{channel}"));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("period"), b"100000\n").unwrap();
            fs::write(path.join("duty_cycle"), b"30000\n").unwrap();
            fs::write(path.join("enable"), b"1\n").unwrap();
        }
        for (channel, period) in [5_000_000, 6_000_000, 7_500_000, 10_000_000].into_iter().enumerate() {
            let path = root.join(format!("devices/capture/pwm{channel}"));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("capture"), format!("{period} 100\n")).unwrap();
        }
        Self { root }
    }
    fn profile(&self, policy: CvFanPwmPolicy) -> CvFanProfile {
        CvFanProfile::s19kpro_cv_bhb56(self.root.clone(), "class/pwm/pwmchip8".into(), "class/pwm/pwmchip12".into(), [2, 0, 3, 1], policy).unwrap()
    }
    fn owner(&self) -> CvSysfsFan { CvSysfsFan::open(self.profile(CvFanPwmPolicy::Home)).unwrap() }
    fn duty(&self, channel: usize) -> Vec<u8> { fs::read(self.root.join(format!("devices/output/pwm{channel}/duty_cycle"))).unwrap() }
    fn capture(&self, channel: usize, value: &[u8]) { fs::write(self.root.join(format!("devices/capture/pwm{channel}/capture")), value).unwrap(); }
    fn tree(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn collect(root: &Path, at: &Path, values: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(at).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                let relative = path.strip_prefix(root).unwrap().to_path_buf();
                if kind.is_dir() { values.insert(relative, b"directory".to_vec()); collect(root, &path, values); }
                else if kind.is_symlink() { values.insert(relative, fs::read_link(&path).unwrap().to_string_lossy().as_bytes().to_vec()); }
                else { values.insert(relative, fs::read(path).unwrap()); }
            }
        }
        let mut values = BTreeMap::new();
        collect(&self.root, &self.root, &mut values);
        values
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); } }

#[test]
fn diagnostic_consumes_real_class_aliases_and_explicit_mapping_without_writes() {
    let fixture = Fixture::new();
    let before = fixture.tree();
    let owner = fixture.owner();
    let report = read_cv_fan_diagnostic(&owner).unwrap();
    assert_eq!(report.pwm_percent, 30);
    assert_eq!(report.fan_count, 4);
    assert!(report.tach_available);
    assert_eq!(report.readings, vec![(0, 4000), (1, 6000), (2, 3000), (3, 5000)]);
    assert!(!report.pwm_command_performed);
    assert!(!report.physical_board_identity_proven);
    assert!(!report.hardware_boot_or_mining_qualified);
    assert_eq!(before, fixture.tree(), "diagnostic must not export/write period, enable or duty");
}

#[test]
fn checked_home_commands_use_common_percent_units_and_keep_period_enable_unchanged() {
    let fixture = Fixture::new();
    let owner = fixture.owner();
    let consumed: &dyn FanAccess = &owner;
    for (requested, applied, duty) in [(10, 10, "10000\n"), (255, 30, "30000\n"), (0, 0, "0\n")] {
        let receipt = consumed.set_speed_checked(requested).unwrap();
        assert_eq!(receipt.requested_pwm(), applied);
        assert_eq!(receipt.observed_pwm(), applied);
        assert_eq!(fixture.duty(0), duty.as_bytes());
        assert_eq!(fixture.duty(1), duty.as_bytes());
        let report = read_cv_fan_diagnostic(&owner).unwrap();
        assert_eq!(report.pwm_percent, applied);
        for channel in 0..2 {
            assert_eq!(fs::read(fixture.root.join(format!("devices/output/pwm{channel}/period"))).unwrap(), b"100000\n");
            assert_eq!(fs::read(fixture.root.join(format!("devices/output/pwm{channel}/enable"))).unwrap(), b"1\n");
        }
    }
}

#[test]
fn higher_mode_requires_a_separate_explicit_ceiling() {
    let fixture = Fixture::new();
    let owner = CvSysfsFan::open(fixture.profile(CvFanPwmPolicy::ExplicitHigherMode { ceiling: 71 })).unwrap();
    let consumed: &dyn FanAccess = &owner;
    let receipt = consumed.set_speed_checked(100).unwrap();
    assert_eq!(receipt.observed_pwm(), 71);
    assert_eq!(fixture.duty(0), b"71000\n");
    for ceiling in [0, 30, 101, 255] {
        assert!(CvFanProfile::s19kpro_cv_bhb56(fixture.root.clone(), "class/pwm/pwmchip8".into(), "class/pwm/pwmchip12".into(), [0, 1, 2, 3], CvFanPwmPolicy::ExplicitHigherMode { ceiling }).is_err());
    }
}

#[test]
fn missing_or_duplicate_explicit_mapping_and_relative_root_are_refused() {
    let fixture = Fixture::new();
    for map in [[0, 0, 2, 3], [0, 1, 2, 4]] {
        assert!(CvFanProfile::s19kpro_cv_bhb56(fixture.root.clone(), "class/pwm/pwmchip8".into(), "class/pwm/pwmchip12".into(), map, CvFanPwmPolicy::Home).is_err());
    }
    assert!(CvFanProfile::s19kpro_cv_bhb56(".".into(), "class/pwm/pwmchip8".into(), "class/pwm/pwmchip12".into(), [0, 1, 2, 3], CvFanPwmPolicy::Home).is_err());
}

#[test]
fn startup_period_is_not_silently_retimed_or_enabled() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("devices/output/pwm0/period"), b"1000000\n").unwrap();
    let before = fixture.tree();
    assert!(CvSysfsFan::open(fixture.profile(CvFanPwmPolicy::Home)).is_err());
    assert_eq!(before, fixture.tree());
    fs::write(fixture.root.join("devices/output/pwm0/period"), b"100000\n").unwrap();
    fs::write(fixture.root.join("devices/output/pwm1/enable"), b"0\n").unwrap();
    let before = fixture.tree();
    assert!(CvSysfsFan::open(fixture.profile(CvFanPwmPolicy::Home)).is_err());
    assert_eq!(before, fixture.tree());
}

#[test]
fn provider_resource_compatible_channel_count_and_dt_cells_are_checked() {
    for which in ["resource", "compatible", "npwm", "cells"] {
        let fixture = Fixture::new();
        match which {
            "resource" => fs::write(fixture.root.join("firmware/devicetree/base/pwm@3062000/reg"), [0u8; 16]).unwrap(),
            "compatible" => fs::write(fixture.root.join("firmware/devicetree/base/pwm@3062000/compatible"), b"cvitek,other\0").unwrap(),
            "npwm" => fs::write(fixture.root.join("devices/output/npwm"), b"1\n").unwrap(),
            _ => fs::write(fixture.root.join("firmware/devicetree/base/#address-cells"), 1u32.to_be_bytes()).unwrap(),
        }
        assert!(CvSysfsFan::open(fixture.profile(CvFanPwmPolicy::Home)).is_err());
    }
}

#[test]
fn capture_period_units_rounding_and_measured_zero_are_consumed() {
    let fixture = Fixture::new();
    let owner = fixture.owner();
    fixture.capture(2, b"4350000 0\n");
    let report = read_cv_fan_diagnostic(&owner).unwrap();
    assert_eq!(report.readings[0], (0, 6890));
    fixture.capture(2, b"30000000001 0\n");
    let report = read_cv_fan_diagnostic(&owner).unwrap();
    assert!(report.tach_available);
    assert_eq!(report.readings[0], (0, 0), "valid long period is distinct from read failure");
}

#[test]
fn malformed_zero_overflow_and_oversized_capture_revoke_every_fresh_channel() {
    let bad: Vec<Vec<u8>> = vec![b"0 0\n".to_vec(), b"-1 0\n".to_vec(), b"junk\n".to_vec(), b"1 0\n".to_vec(), b"5000000 junk\n".to_vec(), b"5000000 0 extra\n".to_vec(), vec![b'1'; 129], vec![255]];
    for bytes in bad {
        let fixture = Fixture::new();
        let owner = fixture.owner();
        fixture.capture(2, &bytes);
        let report = read_cv_fan_diagnostic(&owner).unwrap();
        assert!(!report.tach_available);
        assert!(report.readings.is_empty());
        assert!(report.unavailable_reason.is_some());
        fixture.capture(2, b"5000000 0\n");
        let report = read_cv_fan_diagnostic(&owner).unwrap();
        assert!(!report.tach_available, "a later byte repair must not revive a revoked owner");
        assert!(report.readings.is_empty());
    }
}

#[test]
fn leaf_read_loss_or_replacement_cannot_reuse_last_good_rpm() {
    for replace in [false, true] {
        let fixture = Fixture::new();
        let owner = fixture.owner();
        let capture = fixture.root.join("devices/capture/pwm2/capture");
        fs::remove_file(&capture).unwrap();
        if replace { fs::write(&capture, b"5000000 0\n").unwrap(); }
        assert!(read_cv_fan_diagnostic(&owner).is_err());
        assert!(!owner.tach_available());
        assert!(owner.get_per_fan_rpm().is_empty());
    }
}

#[test]
fn a_retargeted_class_alias_is_not_a_new_hardware_owner() {
    let fixture = Fixture::new();
    let owner = fixture.owner();
    let alias = fixture.root.join("class/pwm/pwmchip8");
    fs::remove_file(&alias).unwrap();
    symlink("../../devices/capture", &alias).unwrap();
    let before0 = fixture.duty(0);
    let before1 = fixture.duty(1);
    assert!(read_cv_fan_diagnostic(&owner).is_err());
    assert!(owner.set_speed_checked(10).is_err());
    assert!(!owner.tach_available());
    assert_eq!(before0, fixture.duty(0));
    assert_eq!(before1, fixture.duty(1));
}

#[test]
fn escaped_alias_or_symlink_leaf_is_refused_without_io_to_unknown_target() {
    let fixture = Fixture::new();
    let alias = fixture.root.join("class/pwm/pwmchip8");
    fs::remove_file(&alias).unwrap();
    symlink(std::env::temp_dir(), &alias).unwrap();
    assert!(CvSysfsFan::open(fixture.profile(CvFanPwmPolicy::Home)).is_err());
    let fixture = Fixture::new();
    let leaf = fixture.root.join("devices/capture/pwm2/capture");
    fs::remove_file(&leaf).unwrap();
    symlink("../pwm0/capture", &leaf).unwrap();
    assert!(CvSysfsFan::open(fixture.profile(CvFanPwmPolicy::Home)).is_err());
}

struct FailSecondWrite { calls: AtomicUsize }
impl DutyWriter for FailSecondWrite {
    fn write(&self, attribute: &mut Attribute, directory: &Directory, value: &str) -> Result<()> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 1 { return Err(error("injected second duty I/O failure")); }
        FileDutyWriter.write(attribute, directory, value)
    }
}
#[test]
fn actual_first_write_plus_injected_second_io_failure_is_partial_not_success() {
    let fixture = Fixture::new();
    let owner = CvSysfsFan::open_with_writer(fixture.profile(CvFanPwmPolicy::Home), Box::new(FailSecondWrite { calls: AtomicUsize::new(0) })).unwrap();
    let consumed: &dyn FanAccess = &owner;
    assert!(consumed.set_speed_checked(10).is_err());
    assert_eq!(fixture.duty(0), b"10000\n");
    assert_eq!(fixture.duty(1), b"30000\n");
    assert!(!consumed.tach_available());
    assert!(read_cv_fan_diagnostic(&owner).is_err());
    // Explicit subsequent command can restore matching duties; that is not a
    // rollback or tach-evidence revival, and it starts no service/hash power.
    assert_eq!(consumed.set_speed_checked(30).unwrap().observed_pwm(), 30);
    assert!(!read_cv_fan_diagnostic(&owner).unwrap().tach_available);
}

struct WrongSecondReadback { calls: AtomicUsize }
impl DutyWriter for WrongSecondReadback {
    fn write(&self, attribute: &mut Attribute, directory: &Directory, value: &str) -> Result<()> {
        let wrong = self.calls.fetch_add(1, Ordering::SeqCst) == 1;
        FileDutyWriter.write(attribute, directory, if wrong { "1000\n" } else { value })
    }
}
#[test]
fn real_mismatching_second_attribute_readback_cannot_mint_command_receipt() {
    let fixture = Fixture::new();
    let owner = CvSysfsFan::open_with_writer(fixture.profile(CvFanPwmPolicy::Home), Box::new(WrongSecondReadback { calls: AtomicUsize::new(0) })).unwrap();
    let consumed: &dyn FanAccess = &owner;
    assert!(consumed.set_speed_checked(10).is_err());
    assert_eq!(fixture.duty(0), b"10000\n");
    assert_eq!(fixture.duty(1), b"1000\n");
    assert!(!consumed.tach_available());
}

#[test]
fn stale_sample_is_unknown_and_cannot_be_revived_by_cached_values() {
    let fixture = Fixture::new();
    let mut owner = fixture.owner();
    owner.started = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
    assert!(!owner.tach_available());
    let report = read_cv_fan_diagnostic(&owner).unwrap();
    assert!(!report.tach_available);
    assert!(report.readings.is_empty());
}
