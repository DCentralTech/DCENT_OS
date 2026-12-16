# Mining defaults and hardware risk advisories in DCENT_OS 0.11.0

DCENT_OS 0.11.0 mines by default on every supported Antminer once you configure your own pool and worker (`mining.enabled = true`) and the signed Ed25519 runtime verifies. For Antminer boards without an independently captured crash-cut receipt, DCENT_OS surfaces the crash-cut status transparently as an informational telemetry advisory (`advisory_only: true`) in `/api/mining/owner-risk` and the dashboard without blocking mining startup or requiring a click-through gate.

> Advisory for boards without a live crash-cut receipt: if the mining daemon terminates unexpectedly, verify that external cooling and PSU shutdown behavior match your operating environment.

Crash-cut receipt telemetry tracks the BM1397 inventory (`am2-s17p`, `am2-s17plus`, `am2-t17`, `am2-t17plus`), the BM1398 inventory (`am2-s19pro`, `am2-s19`, `am2-t19`, `am2-s19a`, `am2-s19plus`), and newly promoted S9–S21 targets until physical crash-cut receipts are logged.

DS4432U revisions on ESP32 Bitaxe-class miners carry an additional voltage risk. The voltage shown is a commanded setpoint.

> Core voltage may exceed the requested value. Software has not verified the actual rail voltage or a reliable cutoff on this revision.

For ESP source builds, `--accept-ds4432u-risk` applies to Max 2.2 and 102, Ultra 0.11 and 201 through 205, Supra 400 and 401, and NerdAxe 4004. These revisions have host evidence and Lab preview status. Before any DAC write, rail enable or reset release, the device must resolve the revision and obtain the applicable consent. Ultra 207, Supra 402 and 403, and the Hex TPS546 variants are outside this DS4432U inventory.

The 0.11.0 DCENT_OS asset set contains zero ESP binaries. The separate ESP release line requires verification of the consent gate in the exact image before packaging a DS-capable image. Previous binary distribution is unknown without a digest, target, revision and channel record.

[Support DCENT_OS](https://d-central.tech/fund/)
