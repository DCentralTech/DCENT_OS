use dcentrald_common::runtime_hardware_recipe::{
    install, HardwareRecipeProfile, RuntimeHardwareRecipe,
};
use dcentrald_common::BoardDesc;
use dcentrald_hal::serial_chain::SerialChainBackend;
use std::{
    env,
    fs::File,
    io::Read,
    os::fd::{AsRawFd, FromRawFd},
    process::Command,
    ptr,
};

pub(super) const CONTROL: (u8, u32) = (0x14, 0x1234_5678);
const PAIR: [(u8, u32); 2] = [(0x2C, 0x007C_0003), (0x34, 0x000F_0003)];
const FLAG: &str = "DCENT_BM1362_ENABLE_UART_RELAY_LAB";
const PROFILE: &str = "PF03B_WIRE_TEST_PROFILE";

pub(super) fn check_wire_log(
    test: &str,
    route: &str,
    stage_count: usize,
    write: impl FnOnce(SerialChainBackend, &str),
) {
    // Isolate the installed OnceLock and each override from concurrent tests.
    if let Ok(profile) = env::var(PROFILE) {
        let setting = env::var(FLAG).ok();
        let recipe = RuntimeHardwareRecipe::resolve(
            BoardDesc::lookup("am2-s19j").unwrap(),
            "Zynq am2",
            route,
            profile.parse().unwrap(),
        )
        .unwrap();
        install(recipe).unwrap();
        let frames = capture_broadcasts(write);
        assert_eq!(
            frames.last(),
            Some(&CONTROL),
            "missing final control: {frames:x?}"
        );
        let mut expected = Vec::new();
        if cfg!(feature = "lab")
            && matches!(
                setting.as_deref(),
                Some("1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON")
            )
        {
            expected = PAIR.repeat(stage_count);
        }
        expected.push(CONTROL);
        assert_eq!(
            frames, expected,
            "{profile}/{route} setting={setting:?} decoded={frames:x?}"
        );
        eprintln!("PF03B wire checked {profile}/{route} {setting:?} {frames:x?}");
        return;
    }

    for profile in [
        HardwareRecipeProfile::BoardDefault,
        HardwareRecipeProfile::Xil25Loki,
    ] {
        for setting in [
            None,
            Some("0"),
            Some(""),
            Some("false"),
            Some("invalid"),
            Some("1"),
            Some("true"),
            Some("TRUE"),
            Some("yes"),
            Some("YES"),
            Some("on"),
            Some("ON"),
        ] {
            let mut command = Command::new(env::current_exe().unwrap());
            command
                .args(["--exact", test, "--nocapture"])
                .env(PROFILE, profile.as_str())
                .env_remove(FLAG);
            if let Some(value) = setting {
                command.env(FLAG, value);
            }
            let output = command.output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            let receipt = format!(
                "PF03B wire checked {}/{route} {setting:?} ",
                profile.as_str()
            );
            assert_eq!(output.status.code(), Some(0), "{receipt}\n{stderr}");
            let line = stderr
                .lines()
                .find(|line| line.starts_with(&receipt))
                .unwrap_or_else(|| panic!("missing child receipt: {receipt}"));
            println!("{line}");
        }
    }
}

fn capture_broadcasts(write: impl FnOnce(SerialChainBackend, &str)) -> Vec<(u8, u32)> {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty initializes two fresh descriptors. All optional inputs are null.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
            )
        },
        0
    );
    // SAFETY: the successful openpty call transferred ownership of both descriptors.
    let (mut master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
    let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
    let backend = SerialChainBackend::open_native_linux_only(0, &path, 115_200).unwrap();
    write(backend, &path);
    drop(slave);

    // Linux returns EIO on the master once the last slave closes and queued
    // bytes have been read. This includes unexpected frames after the control.
    let mut bytes = Vec::new();
    if let Err(error) = master.read_to_end(&mut bytes) {
        assert_eq!(error.raw_os_error(), Some(libc::EIO), "PTY read: {error}");
    }
    let frames = bytes.chunks_exact(11);
    assert!(
        frames.remainder().is_empty(),
        "partial broadcast: {bytes:02x?}"
    );
    frames
        .map(|frame| {
            assert_eq!(
                frame[..5],
                [0x55, 0xAA, 0x51, 0x09, 0x00],
                "invalid broadcast: {frame:02x?}"
            );
            assert_eq!(frame[10], dcentrald_asic::protocol::crc5(&frame[2..10]));
            (
                frame[5],
                u32::from_be_bytes(frame[6..10].try_into().unwrap()),
            )
        })
        .collect()
}
