# DCENT_OS Board Support Matrix (generated)

<!-- GENERATED FILE — DO NOT HAND-EDIT.
Source of truth: DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs
(BoardDesc::all_registered).
Regenerate: cargo run -p dcentrald-common --example export_support_matrix -- --write
Drift gate: cargo test -p dcentrald-common --test support_matrix_generated -->

Every control-board target registered in `DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs`, projected through the real code with the reviewed release vocabulary. This page cannot say anything the registry does not: it is regenerated after every registry change and a CI drift gate fails if the committed copy diverges.

Currently 83 registered rows: 54 INSTALLABLE, 0 ENGINE-BETA, 0 trial, 29 NO-PUBLISHED-ROUTE. A first-install product route exists for: am1-s9, am1-s9i, am1-s9j, am1-s9se, am1-s9k, am1-s15, am1-t15, am1-t9plus, am2-s19j, am2-s19j-classic, am2-s19pro, am2-s19pro-hydro, am2-s19pro-plus-hydro, am2-s19, am2-s19a, am2-s19apro, am2-s19plus, am2-s19xp-hydro, am2-s19exp-hydro, am2-s17p, am2-s17plus, am2-t17, am2-t17plus, am2-s17e, am2-t17e, am2-t19, am2-t19pro-hydro, am2-t19-hydro, am2-s19-hydro, am2-s21-hydro, am2-s21xp-hydro, am2-s21xp-hydro-hv, am2-s21plus-hydro, am2-s21plus-hydro-hv, am2-s21e-hydro, am2-s21e-xp-hydro, am3-bb-s19jpro, am3-s21, am3-s21pro, am3-s21xp, am3-t21, am3-s19k, am3-s19kpro, am3-s19xp, am3-s19jxp, am3-s19jproa, am3-s19jproplus, am3-s19jpro-aml, cv1835-s19jpro, cv1835-s19kpro, cv1835-s19xp, cv1835-s19jxp, cv1835-t21, cv1835-s21plus-hydro.

## Support vocabulary

- **INSTALLABLE** — `first_install_supported`: an implemented product route
  installs DCENT_OS onto this exact target from another OS.
- **ENGINE-BETA** — `ReleaseChannel::Beta`: the work engine for this target is
  on a publishable beta channel; first install from another OS is not a
  product route yet (self-update and lab routes are separate facets).
- **EXPERIMENTAL** and **LAB-PREVIEW** retain the signed trial evidence class.
- **NO-PUBLISHED-ROUTE** — `ReleaseChannel::Unsupported`: nothing is publishable;
  the target exposes management, diagnostic, or retained-evidence surface only.

`channel` is the registry release channel verbatim; `install route` is the
enablement facet's `install_authorization` (denied / lab_only / public_beta /
production); `runtime status` is why the row does or does not run. The
evidence narrative behind each row lives in `SUPPORTED_HARDWARE.md` and the root
`SUPPORT_MATRIX.md`; those pages must never claim more than this table.

## Matrix

| Support | Board target | ASIC | Platform | Channel | Install route | Update mechanism | Runtime status |
|---|---|---|---|---|---|---|---|
| INSTALLABLE | am1-s9 | BM1387 | zynq | beta | public_beta | zynq_ubi_fw_setenv+stock_web_ui_era_a | generic_platform |
| INSTALLABLE | am1-s9i | BM1387 | zynq | beta | public_beta | zynq_ubi_fw_setenv | generic_platform |
| INSTALLABLE | am1-s9j | BM1387 | zynq | beta | public_beta | zynq_ubi_fw_setenv | generic_platform |
| INSTALLABLE | am1-s9se | BM1393 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am1-s9k | BM1393 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am1-s9-hydro | BM1387 | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| NO-PUBLISHED-ROUTE | am1-s9d | BM1387 | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| NO-PUBLISHED-ROUTE | am1-r4 | runtime-discovered | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| NO-PUBLISHED-ROUTE | am1-s11 | runtime-discovered | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| INSTALLABLE | am1-s15 | BM1391 | zynq | beta | public_beta | sd_image | specialised_lifecycle |
| INSTALLABLE | am1-t15 | BM1391 | zynq | beta | public_beta | sd_image | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am1-t9 | BM1387 | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| INSTALLABLE | am1-t9plus | BM1387 | zynq | beta | public_beta | sd_image | specialised_lifecycle |
| INSTALLABLE | am2-s19j | BM1362 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19j-classic | BM1362 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19pro | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19pro-hydro | BM1362 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19pro-plus-hydro | BM1362 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am2-s19pro-hydro-120 | runtime-discovered | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| INSTALLABLE | am2-s19 | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am2-s19i | runtime-discovered | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| INSTALLABLE | am2-s19a | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19apro | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19plus | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19xp-hydro | BM1366 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am2-s19xp-plus-hydro | BM1368 | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| INSTALLABLE | am2-s19exp-hydro | BM1366 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am2-s19proa | BM1398 | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| INSTALLABLE | am2-s17p | BM1397 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s17plus | BM1397 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-t17 | BM1397 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-t17plus | BM1397 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s17e | BM1396 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-t17e | BM1396 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-t19 | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-t19pro-hydro | BM1366 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-t19-hydro | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s19-hydro | BM1398 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21-hydro | BM1368 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21xp-hydro | BM1370 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21xp-hydro-hv | BM1370 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21plus-hydro | BM1370 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21plus-hydro-hv | BM1370 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21e-hydro | BM1370 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| INSTALLABLE | am2-s21e-xp-hydro | BM1370 | zynq | beta | public_beta | zynq_ubi_fw_setenv | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am2-u3s21exph | BM1370 | zynq | unsupported | denied | zynq_ubi_fw_setenv | capture_first |
| NO-PUBLISHED-ROUTE | am3-bb | BM1362 | beaglebone | unsupported | lab_only | sd_image | management_only_by_policy |
| INSTALLABLE | am3-bb-s19jpro | BM1362 | beaglebone | beta | public_beta | sd_image | specialised_lifecycle |
| INSTALLABLE | am3-s21 | BM1368 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| INSTALLABLE | am3-s21pro | BM1370 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| INSTALLABLE | am3-s21xp | BM1370 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | amlogic-s21plus | BM1370 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-s21xpimm | BM1370 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-s21imm | BM1368 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-s21ehydro | BM1370 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-s21proplus | BM1370 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-s21plusplus | BM1370 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-s23 | runtime-discovered | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-u3s23h | runtime-discovered | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | amlogic-u2l9h | runtime-discovered | amlogic | unsupported | denied | none | evidence_retained_not_implemented |
| INSTALLABLE | am3-t21 | BM1368 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| INSTALLABLE | am3-s19k | BM1366 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| INSTALLABLE | am3-s19kpro | BM1366 | amlogic | beta | public_beta | host_nvdata_ubifs | specialised_lifecycle |
| INSTALLABLE | am3-s19xp | BM1366 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| INSTALLABLE | am3-s19jxp | BM1366 | amlogic | beta | public_beta | host_rootfs_window | specialised_lifecycle |
| INSTALLABLE | am3-s19jproa | BM1362 | amlogic | beta | public_beta | host_nvdata_ubifs | specialised_lifecycle |
| INSTALLABLE | am3-s19jproplus | BM1362 | amlogic | beta | public_beta | host_nvdata_ubifs | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | am3-s19jplus | BM1362 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | am3-s19-88 | BM1362 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | am3-s19-126 | BM1362 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| NO-PUBLISHED-ROUTE | am3-s19xp-plus | BM1368 | amlogic | unsupported | denied | host_rootfs_window | management_only_by_policy |
| INSTALLABLE | am3-s19jpro-aml | BM1362 | amlogic | beta | public_beta | host_nvdata_ubifs | specialised_lifecycle |
| INSTALLABLE | cv1835-s19jpro | BM1362 | cvitek | beta | public_beta | cv1835_nvdata_overlay | specialised_lifecycle |
| INSTALLABLE | cv1835-s19kpro | BM1366 | cvitek | beta | public_beta | cv1835_nvdata_overlay | specialised_lifecycle |
| INSTALLABLE | cv1835-s19xp | BM1366 | cvitek | beta | public_beta | cv1835_nvdata_overlay | specialised_lifecycle |
| INSTALLABLE | cv1835-s19jxp | BM1366 | cvitek | beta | public_beta | cv1835_nvdata_overlay | specialised_lifecycle |
| INSTALLABLE | cv1835-t21 | BM1368 | cvitek | beta | public_beta | cv1835_nvdata_overlay | specialised_lifecycle |
| INSTALLABLE | cv1835-s21plus-hydro | BM1370 | cvitek | beta | public_beta | cv1835_nvdata_overlay | specialised_lifecycle |
| NO-PUBLISHED-ROUTE | whatsminer-m60s | runtime-discovered | whatsminer | unsupported | denied | none | evidence_retained_not_implemented |
| NO-PUBLISHED-ROUTE | cv1835-u3s19xph | runtime-discovered | cvitek | unsupported | denied | emmc_content_selector_evidence_only | capture_first |
| NO-PUBLISHED-ROUTE | cv1835-u3s19xpplush | BM1368 | cvitek | unsupported | denied | emmc_content_selector_evidence_only | capture_first |
| NO-PUBLISHED-ROUTE | bcb100-s19jpro | runtime-discovered | stm32mp15 | unsupported | denied | none | evidence_retained_not_implemented |
| NO-PUBLISHED-ROUTE | avalon-nano3s | runtime-discovered | k230 | unsupported | denied | none | evidence_retained_not_implemented |

**Fund / support DCENT_:** https://d-central.tech/fund/
