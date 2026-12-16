// SPDX-License-Identifier: GPL-3.0-only
//! CV1835 brick-vector retirement guards and kernel-ABI controller gate.
//!
//! Permanently retires ONLY the contradicted brick vectors:
//! - Contradicted dev-kit devmem UART MMIO (`0x0500_D000..=0x0501_FFFF`)
//! - Contradicted Zynq FPGA registers (`0x43C0_0000..=0x43CF_FFFF`; CV1835 has no FPGA)
//! - `cvidaemon` UDP `run_reboot` registers (`0x0300_5D00`, `0x0300_5D04`)
//! - Boot-chain / RSA-locked `p1` overwrites (`fip.bin`, `gpt.img`, `boot.emmc`,
//!   `mmcblk0boot0`, `mmcblk0boot1`, `mmcblk0p1`, `ramboot.itb`)
//! - Competing stock `uart_trans` kernel relay module ownership on CV1835 or
//!   unidentified controllers
//!
//! Safe kernel-ABI CV1835 hosts (exact stock DTB `5b62a37d` child compatibles,
//! `/dev/ttyS1..4`, sysfs GPIO/PWM, DT-resolved I2C, `snps,dw-wdt`, without
//! `uart_trans`) are admitted to `cv1835_mining::Cv1835Platform` instead of
//! being blanket-banned.

use crate::{HalError, Result};
use dcentrald_common::s19k_braiins_tmp_deploy::s19k_sha256_hex;
use std::io::Read;

/// Exact SHA-256 of held stock `fdt_cv1835_miner_emmc.dtb` (5/5 bundles identical).
pub(crate) const CV1835_STOCK_FDT_SHA256: &str =
    "5b62a37db90b81a6d6cfac00d9ae515e5024b54d82330cb5b264b54f020659d2";
const CV1835_STOCK_FDT_LEN: usize = 17_895;

/// Retired brick vectors that may NEVER be resurrected on CV1835.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RetiredBrickVector {
    ContradictedDevmemUart0500D000(u32),
    ContradictedFpgaRegister43C0(u32),
    CvidaemonRebootRegister03005D00(u32),
    BootChainOrRsaLockedP1Overwrite(String),
}

/// Permanently refuse contradicted MMIO/devmem addresses on CV1835.
pub(crate) fn reject_retired_mmio_address(addr: u32) -> Result<()> {
    if (0x0500_D000..=0x0501_FFFF).contains(&addr) {
        return Err(HalError::Platform(format!(
            "CV1835 brick-vector retired: contradicted 0x0500D000 devmem UART address 0x{addr:08X} is permanently banned"
        )));
    }
    if (0x43C0_0000..=0x43CF_FFFF).contains(&addr) {
        return Err(HalError::Platform(format!(
            "CV1835 brick-vector retired: fake 0x43C0xxxx FPGA register 0x{addr:08X} is permanently banned (CV1835 has no FPGA)"
        )));
    }
    if addr == 0x0300_5D00 || addr == 0x0300_5D04 {
        return Err(HalError::Platform(format!(
            "CV1835 brick-vector retired: cvidaemon reboot register 0x{addr:08X} is permanently banned"
        )));
    }
    Ok(())
}

/// Permanently refuse writes targeting CV1835 boot-chain or RSA-locked `p1`
/// (`fip.bin`, `gpt.img`, `boot.emmc`, `mmcblk0boot*`, `mmcblk0p1`, `ramboot.itb`).
pub(crate) fn reject_retired_storage_target(target: &str) -> Result<()> {
    let norm = target.trim().to_ascii_lowercase();
    let forbidden = [
        "fip.bin",
        "gpt.img",
        "boot.emmc",
        "ramboot.itb",
        "mmcblk0boot0",
        "mmcblk0boot1",
        "mmcblk0p1",
    ];
    if forbidden.iter().any(|token| norm.contains(token))
        || matches!(norm.as_str(), "p1" | "kernel" | "gpt" | "fip")
    {
        return Err(HalError::Platform(format!(
            "CV1835 brick-vector retired: boot-chain / RSA-locked p1 storage target {target:?} is permanently banned"
        )));
    }
    Ok(())
}

/// The held stock root compatible is `linux,dummy-virt` and it has no model.
/// These exact child-node compatibles identify its CV1835 controller without
/// relying on the optional `uart_trans` module or touching a device endpoint.
pub(crate) fn cv1835_child_identity(root: &std::path::Path) -> bool {
    [
        (
            "clock-controller/compatible",
            b"cvitek,cv1835-clk".as_slice(),
        ),
        (
            "pinctrl@3001000/compatible",
            b"cvitek,pinctrl-cv1835".as_slice(),
        ),
        (
            "cv-emmc@4300000/compatible",
            b"cvitek,cv1835-emmc".as_slice(),
        ),
    ]
    .iter()
    .any(|(path, expected)| {
        std::fs::read(root.join(path))
            .map(|bytes| bytes.split(|b| *b == 0).any(|value| value == *expected))
            .unwrap_or(false)
    })
}

/// Verify that `<sysfs_root>/firmware/fdt` matches the byte-exact held stock
/// CV1835 FDT (`5b62a37d`).
pub(crate) fn has_exact_stock_fdt(sysfs_root: &std::path::Path) -> bool {
    let Ok(file) = std::fs::File::open(sysfs_root.join("firmware/fdt")) else {
        return false;
    };
    let mut dtb = Vec::with_capacity(CV1835_STOCK_FDT_LEN);
    if file
        .take((CV1835_STOCK_FDT_LEN + 1) as u64)
        .read_to_end(&mut dtb)
        .is_err()
    {
        return false;
    }
    dtb.len() == CV1835_STOCK_FDT_LEN && s19k_sha256_hex(&dtb) == CV1835_STOCK_FDT_SHA256
}

/// Controller gate executed before hardware ownership construction.
///
/// - Refuses CV1835 whenever competing stock `uart_trans.ko` is loaded (the
///   safe kernel-ABI CV1835 path owns `/dev/ttyS1..4` exclusively and forbids
///   the stock relay module).
/// - Admits safe kernel-ABI CV1835 (when `uart_trans_loaded == false`) so
///   `Cv1835Platform` can take gated ownership after verifying exact stock FDT
///   `5b62a37d` and rail admission.
/// - Continues refusing `uart_trans` on any unidentified controller so the
///   module name alone can never select a SoC or fall through to Amlogic.
pub(crate) fn require_supported_controller(
    cpuinfo: &str,
    compatible: &str,
    model: &str,
    uart_trans_loaded: bool,
    cv1835_children: bool,
) -> Result<()> {
    let is_cv1835 = cv1835_children
        || [cpuinfo, compatible, model]
            .iter()
            .any(|value| value.to_ascii_lowercase().contains("cv1835"));
    if is_cv1835 {
        if uart_trans_loaded {
            return Err(HalError::Platform(
                "CV1835 kernel-ABI runtime refuses competing stock uart_trans module; unload uart_trans before acquiring /dev/ttyS1..4".into(),
            ));
        }
        return Ok(());
    }
    // uart_trans exists on several SoCs. Its name cannot authorize CV1835
    // GPIOs or justify falling through to the Amlogic ttyS convention.
    if uart_trans_loaded && super::classify_soc_evidence(cpuinfo, compatible).is_none() {
        return Err(HalError::Platform(
            "uart_trans controller identity is unknown; refusing hardware ownership".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_dtb_children_identify_cv1835_and_gate_on_uart_trans() {
        use std::io::Write;
        let held_dtb = include_bytes!(
            "../../../../br2_external_dcentos/board/cvitek/r16-stock-evidence/fixtures/fdt_cv1835_miner_emmc.dtb"
        );
        let fdt = super::super::cvitek_stock_evidence::parse_fdt(held_dtb)
            .expect("held stock DTB parses");
        let root_node = fdt.node("/").expect("held root node");
        let compatible = root_node.prop_str("compatible").expect("root compatible");
        assert_eq!(compatible, "linux,dummy-virt");
        assert!(root_node.prop_str("model").is_none());
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "dcent-cv1835-child-identity-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        assert!(!cv1835_child_identity(&root));
        for path in ["/clock-controller", "/pinctrl@3001000", "/cv-emmc@4300000"] {
            let node = fdt.node(path).expect("exact held child path");
            let bytes = &node
                .props
                .iter()
                .find(|(name, _)| name == "compatible")
                .expect("held child compatible")
                .1;
            let directory = root.join(path.trim_start_matches('/'));
            std::fs::create_dir(&directory).unwrap();
            let property = directory.join("compatible");
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&property)
                .unwrap();
            file.write_all(bytes).unwrap();
            drop(file);
            assert!(cv1835_child_identity(&root), "held child {path}");
            // Safe kernel-ABI CV1835 without uart_trans is admitted to Cv1835Platform.
            assert!(require_supported_controller(
                "",
                &compatible,
                "",
                false,
                cv1835_child_identity(&root)
            )
            .is_ok());
            // Competing stock uart_trans MUST still be refused.
            assert!(require_supported_controller(
                "",
                &compatible,
                "",
                true,
                cv1835_child_identity(&root)
            )
            .is_err());
            std::fs::remove_file(&property).unwrap();
            std::fs::remove_dir(&directory).unwrap();
            assert!(!cv1835_child_identity(&root));
        }

        // Exact stock FDT verification.
        let fw = root.join("firmware");
        std::fs::create_dir(&fw).unwrap();
        std::fs::write(fw.join("fdt"), held_dtb).unwrap();
        assert!(has_exact_stock_fdt(&root));
        std::fs::write(fw.join("fdt"), b"wrong-fdt").unwrap();
        assert!(!has_exact_stock_fdt(&root));
        std::fs::remove_file(fw.join("fdt")).unwrap();
        std::fs::remove_dir(&fw).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn contradicted_brick_vectors_remain_permanently_retired() {
        for addr in [
            0x0500_D000u32,
            0x0500_E000,
            0x0501_0000,
            0x43C0_0000,
            0x43C0_0088,
            0x0300_5D00,
            0x0300_5D04,
        ] {
            assert!(
                reject_retired_mmio_address(addr).is_err(),
                "0x{addr:08X} must remain retired"
            );
        }
        // Safe S37 pinctrl address is not a retired brick vector.
        assert!(reject_retired_mmio_address(0x0300_118C).is_ok());

        for target in [
            "fip.bin",
            "gpt.img",
            "boot.emmc",
            "ramboot.itb",
            "/dev/mmcblk0boot0",
            "/dev/mmcblk0boot1",
            "/dev/mmcblk0p1",
            "p1",
            "kernel",
        ] {
            assert!(
                reject_retired_storage_target(target).is_err(),
                "{target} must remain retired"
            );
        }
        // Reversible Layer A /nvdata and Layer B p3 overlay targets are allowed.
        assert!(reject_retired_storage_target("/nvdata/dcentos/service-v1").is_ok());
        assert!(reject_retired_storage_target("/dev/mmcblk0p3").is_ok());
        assert!(reject_retired_storage_target("minerfs").is_ok());
    }

    #[test]
    fn cv1835_refuses_uart_trans_and_admits_clean_kernel_abi() {
        for (cpu, compatible, model) in [
            ("Hardware: CV1835", "", ""),
            ("", "cvitek,cv1835", ""),
            ("", "", "Sophgo CV1835"),
            ("Hardware: AM33XX", "cvitek,cv1835", ""),
        ] {
            assert!(require_supported_controller(cpu, compatible, model, true, false).is_err());
            assert!(require_supported_controller(cpu, compatible, model, false, false).is_ok());
        }
        assert!(require_supported_controller("", "linux,dummy-virt", "", true, true).is_err());
        assert!(require_supported_controller("", "linux,dummy-virt", "", false, true).is_ok());
    }

    #[test]
    fn shared_module_is_not_a_controller_identity() {
        assert!(require_supported_controller("", "", "", true, false).is_err());
        for (cpu, compatible) in [
            ("Hardware\t: AM33XX", "ti,am335x-bone-black"),
            ("", "amlogic,meson-axg"),
            ("", "xlnx,zynq-7000"),
        ] {
            assert!(require_supported_controller(cpu, compatible, "", true, false).is_ok());
        }
        assert!(require_supported_controller("", "", "", false, false).is_ok());
    }
}
