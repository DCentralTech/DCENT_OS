// These signed-card selectors exercise the existing BB owner's entry refusal.
// The G marking is synthetic corroboration of protocol only.
#[test]
fn b3_bm1366_bb_admission() {
    use crate::daemon_lifecycle::PlatformIdentitySnapshot;
    use crate::{
        admit_board_desc_runtime_dispatch, selected_runtime_dispatch, RuntimeDispatchKind,
    };
    use dcentrald_api_types::deployed_eeprom::decode_deployed_eeprom;
    use dcentrald_api_types::hashboard_eeprom::observed_protocol_from_deployed_page;
    use dcentrald_common::board_desc::{AsicProtocolIdentity, BoardDesc};

    let dispatch = selected_runtime_dispatch(true, false, false, false, false, false, false);
    assert_eq!(dispatch, RuntimeDispatchKind::Am3BeagleBone);
    for (target, selector, corroborated) in [
        ("am3-bb-s19xp", "BHB56801", false),
        ("am3-bb-s19xp", "BHB56802", false),
        ("am3-bb-s19kpro", "BHB56902", true),
        ("am3-bb-s19kpro", "BHB56903", true),
        ("am3-bb-s19kpro", "BHB56907", true),
        ("am3-bb-s19kpro", "BHB56902-", false),
    ] {
        let page = bb_identity_page_for_class(5, selector, "S1GX23CM2E", None);
        let decoded = decode_deployed_eeprom(&page).unwrap();
        assert_eq!(decoded.board_name, selector);
        assert_eq!(
            observed_protocol_from_deployed_page(&page),
            corroborated.then_some(AsicProtocolIdentity::Bm1366)
        );
        let identity = PlatformIdentitySnapshot {
            declared_board_target: Some(target.into()),
            observed_board_target: None,
            board_desc: BoardDesc::lookup(target),
            declared_platform_marker: Some("am3-bb".into()),
            declared_subtype: None,
            declared_psu_hardware_variant: None,
            observed_control_board: "am335x".into(),
        };
        assert!(identity.board_desc.is_none());
        let refusal = admit_board_desc_runtime_dispatch(
            identity.board_desc,
            dispatch,
            true,
            Some(AsicProtocolIdentity::Bm1366),
        )
        .unwrap_err();
        assert!(refusal.contains("no BoardDesc is registered"), "{refusal}");
        // capture returns before any GPIO, UART, watchdog or I2C ownership.
        let err = Am3BbRouteReceipt::capture(&identity).err().unwrap();
        assert!(err
            .to_string()
            .contains("runtime admission snapshot names board target"));
        assert!(resolve_am3_bb_chips_per_chain(Some("s19jpro"), Some("BM1366"), None).is_err());
        println!(
            "B3_SELECTOR_ROW {}",
            serde_json::json!({
                "target": target,
                "decoded_name": decoded.board_name,
                "deployed_protocol": format!("{:?}", observed_protocol_from_deployed_page(&page)),
                "selected_dispatch": format!("{dispatch:?}"),
                "catalog_refusal": refusal,
                "route_refusal": err.to_string(),
            })
        );
    }
    assert!(BoardDesc::lookup("am3-bb-s19jpro").is_some());
    let exact = BoardDesc::lookup("am3-bb-s19jpro");
    assert!(admit_board_desc_runtime_dispatch(
        exact,
        dispatch,
        true,
        Some(AsicProtocolIdentity::Bm1362)
    )
    .is_ok());
    assert!(admit_board_desc_runtime_dispatch(
        exact,
        dispatch,
        true,
        Some(AsicProtocolIdentity::Bm1366)
    )
    .is_err());
    let aml = BoardDesc::lookup("am3-s19k");
    assert!(aml.is_some());
    assert!(admit_board_desc_runtime_dispatch(
        aml,
        RuntimeDispatchKind::Serial,
        true,
        Some(AsicProtocolIdentity::Bm1366)
    )
    .is_ok());
    assert!(admit_board_desc_runtime_dispatch(
        aml,
        dispatch,
        true,
        Some(AsicProtocolIdentity::Bm1366)
    )
    .is_err());
    assert_eq!(
        resolve_am3_bb_chips_per_chain(Some("s19jpro"), Some("BM1362"), None).unwrap(),
        126
    );
}

/// Count attempted mutable opens, non-stdio writes and ioctls across the
/// production selector test and all its threads. The broker runs the fixture
/// separately to establish that the recorder sees an ordinary-file write.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Linux diagnostic requiring strace and Python 3"]
fn b3_bb_selector_refusals_have_zero_recorded_device_io() {
    use std::ffi::OsStr;
    use std::path::Path;
    use std::process::{Command, Output};

    #[derive(Debug, Default)]
    struct Counts {
        opens: usize,
        mutable_opens: usize,
        non_stdio_writes: usize,
        non_stdio_ioctls: usize,
    }

    fn trace(root: &Path, label: &str, program: &Path, args: &[&OsStr]) -> (Output, Counts) {
        let prefix = root.join(label);
        let output = Command::new("/usr/bin/strace")
            .args(["-ff", "-qq", "-o"])
            .arg(&prefix)
            .args([
                "-e",
                "trace=open,openat,openat2,creat,write,writev,pwrite64,pwritev,pwritev2,ioctl",
                "-e",
                "raw=write,writev,pwrite64,pwritev,pwritev2,ioctl",
                "--",
            ])
            .arg(program)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{label} child or recorder failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut count = Counts::default();
        let prefix = format!("{label}.");
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if !entry.file_name().to_string_lossy().starts_with(&prefix) {
                continue;
            }
            let transcript = std::fs::read_to_string(entry.path()).unwrap();
            for line in transcript.lines() {
                let Some((call, args)) = line.split_once('(') else {
                    continue;
                };
                match call {
                    "open" | "openat" | "openat2" | "creat" => {
                        count.opens += 1;
                        if call == "creat"
                            || ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_TMPFILE"]
                                .iter()
                                .any(|flag| args.contains(flag))
                        {
                            count.mutable_opens += 1;
                        }
                    }
                    "write" | "writev" | "pwrite64" | "pwritev" | "pwritev2" | "ioctl" => {
                        let (fd, _) = args.split_once(',').unwrap();
                        let fd = fd.trim();
                        let descriptor = match fd.strip_prefix("0x") {
                            Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
                            None => fd.parse::<u64>().unwrap(),
                        };
                        if descriptor > 2 {
                            if call == "ioctl" {
                                count.non_stdio_ioctls += 1;
                            } else {
                                count.non_stdio_writes += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        assert!(count.opens > 0, "empty trace for {label}");
        (output, count)
    }

    let root = TempGpioRoot::new();
    let fixture = root.path().join("ordinary-file");
    let (_, control) = trace(root.path(), "control", Path::new("/usr/bin/python3"), &[
        OsStr::new("-I"), OsStr::new("-S"), OsStr::new("-B"), OsStr::new("-c"),
        OsStr::new("import os,sys; fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT,0o600); os.write(fd,b'x'); os.close(fd)"),
        fixture.as_os_str(),
    ]);
    assert_eq!(std::fs::read(&fixture).unwrap(), b"x");
    assert!(
        control.mutable_opens > 0 && control.non_stdio_writes > 0,
        "{control:?}"
    );

    let (output, actual) = trace(
        root.path(),
        "admission",
        &std::env::current_exe().unwrap(),
        &[
            OsStr::new("--exact"),
            OsStr::new("am3_bb_mining::tests::b3_bm1366_bb_admission"),
            OsStr::new("--test-threads=1"),
            OsStr::new("--show-output"),
        ],
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("am3_bb_mining::tests::b3_bm1366_bb_admission ... ok"));
    let rows: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("B3_SELECTOR_ROW "))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 6);
    assert_eq!(actual.mutable_opens, 0, "{actual:?}");
    assert_eq!(actual.non_stdio_writes, 0, "{actual:?}");
    assert_eq!(actual.non_stdio_ioctls, 0, "{actual:?}");
    println!(
        "B3_SELECTOR_IO {}",
        serde_json::json!({
            "selectors": rows.len(), "rows": rows, "observed_open_calls": actual.opens, "mutable_opens": actual.mutable_opens,
            "non_stdio_writes": actual.non_stdio_writes, "non_stdio_ioctls": actual.non_stdio_ioctls,
            "control_mutable_opens": control.mutable_opens, "control_non_stdio_writes": control.non_stdio_writes
        })
    );
}
