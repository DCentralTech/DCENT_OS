use dcentrald_common::runtime_hardware_recipe::{
    am2_default, install, installed, Am2HardwareFlag, HardwareRecipeProfile, RuntimeHardwareRecipe,
};
use dcentrald_common::BoardDesc;
use std::{env, process::Command};

#[test]
fn installed_am2_s19j_recipe_never_authorizes_bm1362_relay_capture() {
    const TEST: &str = "installed_am2_s19j_recipe_never_authorizes_bm1362_relay_capture";
    const CASE: &str = "PF03B_RECIPE_TEST_CASE";

    if let Ok(case) = env::var(CASE) {
        let (profile, route) = case.split_once('/').unwrap();
        let recipe = RuntimeHardwareRecipe::resolve(
            BoardDesc::lookup("am2-s19j").unwrap(),
            "Zynq am2",
            route,
            profile.parse().unwrap(),
        )
        .unwrap();
        install(recipe).unwrap();
        assert!(installed()
            .unwrap()
            .am2_flag(Am2HardwareFlag::Bm1362UartRelay));
        assert!(am2_default(Am2HardwareFlag::SkipFastUart));
        assert!(am2_default(Am2HardwareFlag::SerialWorkDispatch));
        let relay_default = am2_default(Am2HardwareFlag::Bm1362UartRelay);
        let receipt = format!("PF03B case={case} relay_default={relay_default}");
        eprintln!("{receipt}");
        assert!(!relay_default);
        return;
    }

    // Each combination needs a fresh startup-only recipe slot.
    for profile in [
        HardwareRecipeProfile::BoardDefault,
        HardwareRecipeProfile::Xil25Loki,
    ] {
        for route in ["s19j-hybrid", "serial"] {
            let case = format!("{}/{route}", profile.as_str());
            let output = Command::new(env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CASE, &case)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(0), "{case}: {stderr}");
            let receipt = format!("PF03B case={case} relay_default=false");
            assert!(stderr.lines().any(|line| line == receipt), "{stderr}");
            println!("{receipt}");
        }
    }
}
