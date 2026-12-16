use super::*;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    iio: PathBuf,
    devices: PathBuf,
    tree: PathBuf,
    node: PathBuf,
    bus: PathBuf,
    clock: PathBuf,
    gic: PathBuf,
    platform: PathBuf,
    device: PathBuf,
}

fn write_cells(path: &Path, values: &[u32]) {
    fs::write(
        path,
        values
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
}

impl Fixture {
    fn new(bus_name: &str, node_name: &str, number: u32, direct: bool) -> Self {
        let root = std::env::temp_dir().join(format!(
            "dcent-xadc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let iio = root.join("bus/iio/devices");
        let devices = root.join("devices");
        let tree = root.join("firmware/devicetree/base");
        let bus = tree.join(bus_name);
        let node = bus.join(node_name);
        let clock = bus.join("slcr@f8000000/clkc@100");
        let gic = bus.join("intc@f8f01000");
        let platform = devices.join("platform/f8007100.adc");
        let device = platform.join(format!("iio:device{number}"));
        for path in [&iio, &node, &clock, &gic, &device] {
            fs::create_dir_all(path).unwrap();
        }
        write_cells(&bus.join("#address-cells"), &[1]);
        write_cells(&bus.join("#size-cells"), &[1]);
        fs::write(bus.join("ranges"), []).unwrap();
        let slcr = clock.parent().unwrap();
        write_cells(&slcr.join("reg"), &[0xf8000000, 0x1000]);
        write_cells(&slcr.join("#address-cells"), &[1]);
        write_cells(&slcr.join("#size-cells"), &[1]);
        fs::write(slcr.join("compatible"), b"xlnx,zynq-slcr\0syscon\0").unwrap();
        fs::write(slcr.join("ranges"), []).unwrap();
        fs::write(node.join("compatible"), b"xlnx,zynq-xadc-1.00.a\0").unwrap();
        write_cells(&node.join("reg"), &[0xf8007100, 0x20]);
        write_cells(&node.join("clocks"), &[91, 12]);
        write_cells(&node.join("interrupt-parent"), &[73]);
        write_cells(&node.join("interrupts"), &[0, 7, 4]);
        write_cells(&clock.join("phandle"), &[91]);
        write_cells(&clock.join("linux,phandle"), &[91]);
        write_cells(&clock.join("#clock-cells"), &[1]);
        write_cells(&clock.join("reg"), &[0x100, 0x100]);
        fs::write(clock.join("compatible"), b"xlnx,ps7-clkc\0").unwrap();
        let names = (0..48)
            .map(|i| {
                if i == 12 {
                    "pcap\0".to_string()
                } else {
                    format!("clock{i}\0")
                }
            })
            .collect::<String>();
        fs::write(clock.join("clock-output-names"), names).unwrap();
        write_cells(&gic.join("phandle"), &[73]);
        write_cells(&gic.join("#interrupt-cells"), &[3]);
        write_cells(&gic.join("reg"), &[0xf8f01000, 0x1000, 0xf8f00100, 0x100]);
        fs::write(gic.join("compatible"), b"arm,cortex-a9-gic\0arm,gic\0").unwrap();
        fs::write(gic.join("interrupt-controller"), []).unwrap();
        fs::write(device.join("name"), b"xadc\n").unwrap();
        symlink(&device, iio.join(format!("iio:device{number}"))).unwrap();
        symlink(&node, platform.join("of_node")).unwrap();
        if direct {
            symlink(&node, device.join("of_node")).unwrap();
        }
        for (name, value) in ATTRIBUTES.into_iter().zip([
            "2500\n",
            "-2219\n",
            "123.04\n",
            "1365\n",
            "0.732421875\n",
            "2435\n",
            "0.732421875\n",
        ]) {
            fs::write(device.join(name), value).unwrap();
        }
        Self {
            root,
            iio,
            devices,
            tree,
            node,
            bus,
            clock,
            gic,
            platform,
            device,
        }
    }

    fn discover(&self) -> Result<Provider> {
        Provider::discover_in(&self.iio, &self.devices, &self.tree)
    }

    fn rejects(&self, expected: &str) {
        let error = self.discover().unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // This fixture creates only ordinary files/directories and owned symlinks,
        // never mounts; remove_dir_all does not follow the fixture symlinks.
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn legacy_classic_c43_and_modern_node_names_do_not_select_the_sensor() {
    for (bus, node) in [
        ("amba", "adc@f8007100"),
        ("amba@0", "ps7-xadc@f8007100"),
        ("axi", "adc@f8007100"),
    ] {
        let f = Fixture::new(bus, node, 37, true);
        assert_eq!(
            f.discover().unwrap().attribute("in_temp0_raw").unwrap(),
            "2500\n"
        );
    }
}

#[test]
fn exact_held_classic_am2_c43_and_maintained_of_properties_match() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("xadc_provider_fixtures.json")).unwrap();
    let fixtures = fixtures.as_array().unwrap();
    assert_eq!(fixtures.len(), 4);
    for fixture in fixtures {
        let f = Fixture::new("fixture", "adc", 37, false);
        // Ordinary, owned OF-property copies; no device or kernel registration.
        fs::remove_dir_all(&f.tree).unwrap();
        for (path, properties) in fixture["properties"].as_object().unwrap() {
            let directory = f.tree.join(path.strip_prefix('/').unwrap());
            fs::create_dir_all(&directory).unwrap();
            for (name, hex) in properties.as_object().unwrap() {
                let hex = hex.as_str().unwrap();
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                    .collect::<Vec<_>>();
                fs::write(directory.join(name), bytes).unwrap();
            }
        }
        let node = f
            .tree
            .join(fixture["node"].as_str().unwrap().strip_prefix('/').unwrap());
        fs::remove_file(f.platform.join("of_node")).unwrap();
        symlink(&node, f.platform.join("of_node")).unwrap();
        symlink(&node, f.device.join("of_node")).unwrap();
        assert!(f.discover().is_ok(), "{}", fixture["source"]);
    }
}

#[test]
fn platform_parent_of_link_supports_older_iio_layout() {
    let f = Fixture::new("amba", "adc@f8007100", 23, false);
    f.discover().unwrap();
}

#[test]
fn unrelated_device_zero_is_not_a_fallback() {
    let f = Fixture::new("axi", "adc@f8007100", 37, true);
    let other = f.devices.join("other/iio:device0");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("name"), b"unrelated-adc\n").unwrap();
    symlink(other, f.iio.join("iio:device0")).unwrap();
    assert_eq!(
        f.discover().unwrap().attribute("in_temp0_raw").unwrap(),
        "2500\n"
    );
    fs::write(f.device.join("name"), b"unrelated-adc\n").unwrap();
    f.rejects("no uniquely named");
}

#[test]
fn nameless_unrelated_provider_does_not_hide_the_unique_xadc() {
    let f = Fixture::new("axi", "adc@f8007100", 37, true);
    let other = f.devices.join("other/iio:device0");
    fs::create_dir_all(&other).unwrap();
    symlink(other, f.iio.join("iio:device0")).unwrap();
    assert_eq!(
        f.discover().unwrap().attribute("in_temp0_raw").unwrap(),
        "2500\n"
    );
}

#[test]
fn malformed_or_linked_unrelated_name_is_not_silently_ignored() {
    let f = Fixture::new("axi", "adc@f8007100", 37, true);
    let other = f.devices.join("other/iio:device0");
    fs::create_dir_all(&other).unwrap();
    symlink(&other, f.iio.join("iio:device0")).unwrap();
    symlink(f.device.join("name"), other.join("name")).unwrap();
    assert!(f.discover().is_err());
}

#[test]
fn matching_clock_offset_on_another_slcr_resource_is_not_pcap() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    write_cells(
        &f.clock.parent().unwrap().join("reg"),
        &[0xf8010000, 0x1000],
    );
    f.rejects("SLCR clock parent");
}

#[test]
fn two_named_providers_are_rejected_even_if_one_binding_is_invalid() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    let other = f.devices.join("other/iio:device2");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("name"), b"xadc\n").unwrap();
    symlink(other, f.iio.join("iio:device2")).unwrap();
    f.rejects("ambiguous");
}

#[test]
fn wrong_register_address_or_extent_is_rejected() {
    for reg in [[0xf8007000, 0x20], [0xf8007100, 0x1000]] {
        let f = Fixture::new("axi", "adc@f8007100", 1, true);
        write_cells(&f.node.join("reg"), &reg);
        f.rejects("register resource");
    }
}

#[test]
fn axi_softcore_is_not_the_zynq_hardmacro() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::write(f.node.join("compatible"), b"xlnx,axi-xadc-1.00.a\0").unwrap();
    f.rejects("incompatible");
}

#[test]
fn malformed_cells_and_strings_are_rejected() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::write(f.node.join("reg"), [1, 2, 3]).unwrap();
    f.rejects("malformed OF cells");
    write_cells(&f.node.join("reg"), &[0xf8007100, 0x20]);
    fs::write(f.node.join("compatible"), b"xlnx,zynq-xadc-1.00.a").unwrap();
    f.rejects("malformed OF strings");
}

#[test]
fn translated_bus_or_wrong_cell_width_is_rejected() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    write_cells(&f.bus.join("ranges"), &[0, 0x1000, 0x1000]);
    f.rejects("non-identity");
    fs::write(f.bus.join("ranges"), []).unwrap();
    write_cells(&f.bus.join("#address-cells"), &[2]);
    f.rejects("non-identity");
}

#[test]
fn clock_index_and_exact_provider_are_required() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    write_cells(&f.node.join("clocks"), &[91, 15]);
    f.rejects("clock binding");
    write_cells(&f.node.join("clocks"), &[91, 12]);
    fs::write(f.clock.join("compatible"), b"other-clock\0").unwrap();
    f.rejects("clock provider");
}

#[test]
fn pcap_name_and_provider_reference_must_resolve() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::write(f.clock.join("clock-output-names"), b"not-pcap\0").unwrap();
    f.rejects("clock identity");
    write_cells(&f.node.join("clocks"), &[92, 12]);
    f.rejects("unresolved OF provider");
}

#[test]
fn legacy_linux_phandle_without_modern_property_is_supported() {
    let f = Fixture::new("amba@0", "ps7-xadc@f8007100", 1, true);
    fs::remove_file(f.clock.join("phandle")).unwrap();
    f.discover().unwrap();
}

#[test]
fn duplicate_phandle_is_not_selected_by_directory_order() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    let other = f.tree.join("other");
    fs::create_dir(&other).unwrap();
    write_cells(&other.join("phandle"), &[91]);
    f.rejects("duplicate OF phandle");
}

#[test]
fn interrupt_tuple_and_controller_are_required() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    write_cells(&f.node.join("interrupts"), &[0, 7, 1]);
    f.rejects("interrupt binding");
    write_cells(&f.node.join("interrupts"), &[0, 7, 4]);
    write_cells(&f.gic.join("reg"), &[0, 0x1000, 0, 0x100]);
    f.rejects("interrupt provider");
}

#[test]
fn direct_and_platform_of_disagreement_is_rejected() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::remove_file(f.device.join("of_node")).unwrap();
    symlink(&f.clock, f.device.join("of_node")).unwrap();
    f.rejects("bindings disagree");
}

#[test]
fn missing_platform_binding_does_not_fall_back_to_name() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::remove_file(f.platform.join("of_node")).unwrap();
    f.rejects("platform OF binding is missing");
}

#[test]
fn of_link_outside_the_kernel_tree_is_rejected() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::remove_file(f.platform.join("of_node")).unwrap();
    symlink(&f.root, f.platform.join("of_node")).unwrap();
    f.rejects("escapes kernel namespace");
}

#[test]
fn iio_link_outside_devices_is_rejected() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    fs::remove_file(f.iio.join("iio:device1")).unwrap();
    symlink(&f.root, f.iio.join("iio:device1")).unwrap();
    f.rejects("escapes kernel namespace");
}

#[test]
fn all_seven_attributes_are_required_and_must_not_be_links() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    let attribute = f.device.join("in_voltage1_vccaux_scale");
    fs::remove_file(&attribute).unwrap();
    assert!(f.discover().is_err());
    symlink(f.device.join("in_temp0_raw"), &attribute).unwrap();
    f.rejects("not regular");
}

#[test]
fn samples_are_fresh_and_all_channels_use_one_directory() {
    let f = Fixture::new("axi", "adc@f8007100", 37, true);
    let provider = f.discover().unwrap();
    let first = super::super::Xadc::read_all_from(&provider).unwrap();
    fs::write(f.device.join("in_temp0_raw"), b"2600\n").unwrap();
    let second = super::super::Xadc::read_all_from(&provider).unwrap();
    assert!((second.die_temp_c - first.die_temp_c - 12.304).abs() < 0.001);
    assert!((first.vccint_v - 0.99975586).abs() < 0.001);
    assert!((first.vccaux_v - 1.7834473).abs() < 0.001);
    assert_eq!(first.vccint_v, second.vccint_v);
}

#[test]
fn directory_replacement_does_not_redirect_an_admitted_sample() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    let provider = f.discover().unwrap();
    fs::rename(&f.device, f.platform.join("held-old-provider")).unwrap();
    fs::create_dir(&f.device).unwrap();
    fs::write(f.device.join("in_temp0_raw"), b"999999\n").unwrap();
    assert_eq!(provider.attribute("in_temp0_raw").unwrap(), "2500\n");
}

#[test]
fn oversize_and_nonfinite_samples_still_fail() {
    let f = Fixture::new("axi", "adc@f8007100", 1, true);
    let provider = f.discover().unwrap();
    fs::write(f.device.join("in_temp0_raw"), [b'1'; 129]).unwrap();
    assert!(super::super::Xadc::read_all_from(&provider).is_err());
    fs::write(f.device.join("in_temp0_raw"), b"NaN\n").unwrap();
    assert!(super::super::Xadc::read_all_from(&provider)
        .unwrap_err()
        .to_string()
        .contains("non-finite"));
}

// These temporary files exercise the real provider/attribute/conversion path;
// they are synthetic data, never physical sensor or hardware evidence.
fn write_temperature_triplet(f: &Fixture, raw: &str, offset: &str, scale: &str) {
    fs::write(f.device.join("in_temp0_raw"), raw).unwrap();
    fs::write(f.device.join("in_temp0_offset"), offset).unwrap();
    fs::write(f.device.join("in_temp0_scale"), scale).unwrap();
}

#[test]
fn reset_zero_xadc_sample_cannot_mint_startup_ready() {
    use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    // Source-backed standard Zynq tuple; raw0 previously became about -273 C.
    write_temperature_triplet(&f, "0\n", "-2219\n", "123.040771484\n");
    let sample = super::super::Xadc::read_all_from(&f.discover().unwrap());
    let measured = sample.as_ref().ok().map(|reading| reading.die_temp_c);
    assert_eq!(
        measured_startup_thermal_state(measured, 80, 3),
        ThermalSafetyState::NotReady,
        "a zero/reset ADC conversion must not become startup Ready: {sample:?}"
    );
    assert!(sample.is_err());
}

#[test]
fn near_zero_and_below_envelope_xadc_samples_are_unavailable() {
    use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    // raw1 is not caught by a raw0-only workaround. raw1715 is about -62.013 C.
    for raw in ["1\n", "1715\n"] {
        write_temperature_triplet(&f, raw, "-2219\n", "123.040771484\n");
        let sample = super::super::Xadc::read_all_from(&f.discover().unwrap());
        assert_eq!(
            measured_startup_thermal_state(
                sample.as_ref().ok().map(|reading| reading.die_temp_c),
                80,
                3,
            ),
            ThermalSafetyState::NotReady,
            "below-envelope raw={raw:?} must remain unavailable: {sample:?}"
        );
        assert!(sample.is_err());
    }
}

#[test]
fn zero_and_negative_temperature_scale_cannot_mint_startup_ready() {
    use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    for scale in ["0\n", "-0.0\n", "-123.040771484\n"] {
        write_temperature_triplet(&f, "2500\n", "-2219\n", scale);
        let sample = super::super::Xadc::read_all_from(&f.discover().unwrap());
        assert_eq!(
            measured_startup_thermal_state(
                sample.as_ref().ok().map(|reading| reading.die_temp_c),
                80,
                3,
            ),
            ThermalSafetyState::NotReady,
            "nonpositive scale={scale:?} must not manufacture a cool value: {sample:?}"
        );
        assert!(sample.is_err());
    }
}

#[test]
fn supported_subzero_cold_edge_and_normal_xadc_readings_are_preserved() {
    use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    // Includes the supported -55 C region and its conservative error allowance.
    for (raw, expected) in [
        ("1716\n", -61.890),
        ("1723\n", -61.028),
        ("1772\n", -54.999),
        ("2056\n", -20.056),
        ("2219\n", 0.0),
        ("2544\n", 39.988),
    ] {
        write_temperature_triplet(&f, raw, "-2219\n", "123.040771484\n");
        let sample = super::super::Xadc::read_all_from(&f.discover().unwrap()).unwrap();
        assert!(
            (sample.die_temp_c - expected).abs() < 0.001,
            "raw={raw:?}: {sample:?}"
        );
        assert_eq!(
            measured_startup_thermal_state(Some(sample.die_temp_c), 80, 3),
            ThermalSafetyState::Ready
        );
    }
}

#[test]
fn hot_finite_xadc_readings_remain_available_for_emergency() {
    use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    for raw in ["2900\n", "4095\n"] {
        write_temperature_triplet(&f, raw, "-2219\n", "123.040771484\n");
        let sample = super::super::Xadc::read_all_from(&f.discover().unwrap()).unwrap();
        assert!(sample.die_temp_c >= 80.0);
        assert_eq!(
            measured_startup_thermal_state(Some(sample.die_temp_c), 80, 3),
            ThermalSafetyState::Emergency,
            "hot finite data must not be hidden by an upper plausibility filter"
        );
    }
}

#[test]
fn positive_self_describing_temperature_calibration_is_not_pinned_to_one_kernel() {
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    // Deliberately different finite offset/scale/bit-depth-shaped data: this
    // preserves the existing self-describing IIO interface, not a vendor claim.
    write_temperature_triplet(&f, "50000\n", "-15000\n", "1\n");
    let sample = super::super::Xadc::read_all_from(&f.discover().unwrap()).unwrap();
    assert_eq!(sample.die_temp_c, 35.0);
}

#[test]
fn nonfinite_temperature_metadata_remains_unavailable() {
    use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
    let f = Fixture::new("amba", "adc@f8007100", 37, true);
    for (raw, offset, scale) in [
        ("NaN\n", "-2219\n", "123.040771484\n"),
        ("2500\n", "inf\n", "123.040771484\n"),
        ("2500\n", "-2219\n", "-inf\n"),
    ] {
        write_temperature_triplet(&f, raw, offset, scale);
        let sample = super::super::Xadc::read_all_from(&f.discover().unwrap());
        assert!(sample.is_err());
        assert_eq!(
            measured_startup_thermal_state(
                sample.as_ref().ok().map(|reading| reading.die_temp_c),
                80,
                3,
            ),
            ThermalSafetyState::NotReady
        );
    }
}
