//! Host-test vectors for WP-28 bootloader A/B OTA rollback and safe-mode recovery.

pub const QUALIFYING_RESET_CODES: &[(u32, &str)] = &[
    (4, "PANIC"),
    (5, "INT_WDT"),
    (6, "TASK_WDT"),
    (9, "BROWNOUT"),
];

pub const NON_QUALIFYING_RESET_CODES: &[(u32, &str)] = &[
    (1, "POWERON"),
    (3, "SW"),
    (8, "DEEPSLEEP"),
];
