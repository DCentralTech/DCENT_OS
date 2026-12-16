// Exercise startup and terminal OFF through the installed recipe and the real
// gate constructor. Each recipe installs once, in an isolated test process.
mod b2_gpio907_recipes {
    use super::{FakeGpioIo, FakeOp, PsuGpioGate};
    use dcentrald_common::runtime_hardware_recipe::{
        install, HardwareRecipeProfile, RuntimeHardwareRecipe,
    };
    use dcentrald_common::BoardDesc;

    fn run(name: &str, board: &str, route: &str, profile: HardwareRecipeProfile, known: bool) {
        let module = module_path!().split_once("::").unwrap().1;
        let selector = format!("{module}::{name}");
        let args = ["--exact", selector.as_str(), "--nocapture"];
        if !std::env::args().skip(1).eq(args) {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .args(args)
                .output()
                .unwrap();
            let log = String::from_utf8(child.stdout).unwrap();
            assert!(
                child.status.success(),
                "{log}\n{}",
                String::from_utf8_lossy(&child.stderr)
            );
            assert!(log.contains(&format!("{selector} ... ok")), "{log}");
            return;
        }

        let recipe = RuntimeHardwareRecipe::resolve(
            BoardDesc::lookup(board).unwrap(),
            "Zynq am2",
            route,
            profile,
        )
        .unwrap();
        install(recipe).unwrap();
        let io = FakeGpioIo::inherited("in", false);
        let result = PsuGpioGate::assert_with_io(Some("gpio:907"), io.clone());
        if !known {
            assert!(result.is_err());
            assert!(io.snapshot().0.is_empty());
            return;
        }
        let mut gate = result.unwrap();
        let (ops, direction, raw) = io.snapshot();
        assert_eq!(direction, "out");
        assert!(!raw);
        assert!(gate.is_asserted());
        let writes: Vec<_> = ops
            .iter()
            .filter(|op| matches!(op, FakeOp::WriteDirection(_) | FakeOp::WriteValue(_)))
            .collect();
        assert_eq!(
            writes,
            [
                &FakeOp::WriteDirection("high".into()),
                &FakeOp::WriteValue(false)
            ]
        );
        let off = gate.force_safe_off_verified().unwrap();
        assert!(off.off_level());
        assert_eq!(off.gpio(), 907);
        assert!(!gate.is_asserted());
        drop(gate);
        let (final_ops, direction, raw) = io.snapshot();
        assert_eq!(direction, "out");
        assert!(raw);
        assert_eq!(
            &final_ops[ops.len()..],
            [
                FakeOp::WriteDirection("high".into()),
                FakeOp::WriteValue(true),
                FakeOp::ReadValue
            ]
        );
    }

    macro_rules! recipe_case {
        ($name:ident, $board:literal, $route:literal, $profile:ident, $known:literal) => {
            #[test]
            fn $name() {
                run(
                    stringify!($name),
                    $board,
                    $route,
                    HardwareRecipeProfile::$profile,
                    $known,
                );
            }
        };
    }

    recipe_case!(s17_pro, "am2-s17p", "s17-hybrid", BoardDefault, true);
    recipe_case!(s17_plus, "am2-s17plus", "s17-hybrid", BoardDefault, true);
    recipe_case!(t17, "am2-t17", "s17-hybrid", BoardDefault, true);
    recipe_case!(t17_plus, "am2-t17plus", "s17-hybrid", BoardDefault, true);
    recipe_case!(s19, "am2-s19", "serial", BoardDefault, true);
    recipe_case!(s19a, "am2-s19a", "serial", BoardDefault, true);
    recipe_case!(s19_pro, "am2-s19pro", "serial", BoardDefault, true);
    recipe_case!(s19_plus, "am2-s19plus", "serial", BoardDefault, true);
    recipe_case!(t19, "am2-t19", "serial", BoardDefault, true);
    recipe_case!(loki, "am2-s19j", "s19j-hybrid", Xil25Loki, true);
    recipe_case!(generic_s19j, "am2-s19j", "s19j-hybrid", BoardDefault, false);
}
