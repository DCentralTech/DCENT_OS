# Production hardware diagnostics

## XADC temperature reads

`xadc_sysfs_production_diag.rs` is the retained source of the read-only ARM
diagnostic used by the S9 kernel test harness. Its SHA256 is
`497dd5d1a1c6f0a51d271c34e9e576e157ded94c629fe32287ff78279aa59cec`.

The program calls the production `Xadc::read_temp` and `Xadc::read_all` APIs,
captures the actual IIO attributes before and after those calls, and writes one
bounded JSON report. The reported thermal classification uses the software
policy fixture of 75 °C with 3 °C hysteresis. It issues no startup or power
admission receipt. The before/after observations are not an atomic snapshot.

To build, stage this source as
`dcentrald-hal/examples/xadc_sysfs_production_diag.rs` in a fresh, isolated copy
of the daemon workspace, then run:

```sh
cargo build --offline --locked --release \
  --target armv7-unknown-linux-musleabihf \
  -p dcentrald-hal --example xadc_sysfs_production_diag
```

Use default features. The diagnostic deliberately refuses lab, simulated HAL,
recovery and AXI debug features, accepts no arguments or override paths, and
performs blocking operations in an awaited Tokio blocking task. It is kept
outside Cargo's automatic example discovery so it does not change the product
workspace's normal feature builds or image contents.

The guest harness binds the exact executable, kernel, device tree, initramfs
and synthetic register-input transcript. It captures the executable hash before
and after execution, its exit status, stdout and stderr. A model result does
not establish physical calibration, rail health, miner startup or mining.

Build and kernel evidence is recorded in the
retained S9 validation report for the XADC and IIO diagnostic.

## S9 UIO FIFO component test

`bm1387_uio_v1_nonce_pool_component.rs` exercises the production default HAL
command and work FIFOs, BM1387 nonce decoding, header hashing, and a real
Stratum V1 client against a pool on guest loopback. The private peer supplies
one known Genesis nonce after checking the entire four-slot work packet.
It checks pool acknowledgement, duplicate suppression, real socket EOF, and
normal task joins. Share correlation and `ValidShare` construction remain an
explicit test boundary outside the production work dispatcher.

Stage the unchanged file as
`dcentrald/tests/bm1387_uio_v1_nonce_pool_component.rs` in an isolated copy of
the daemon workspace. Keep the existing `dcentrald/tests/f04_oracle/bitcoin_oracle.rs`
helper in that copy. From the workspace root, with the qualified ARMv7 musl
compiler, archiver, and linker environment configured, build without executing:

```sh
cargo test --offline --locked --profile ci-test \
  --target armv7-unknown-linux-musleabihf \
  -p dcentrald --test bm1387_uio_v1_nonce_pool_component --no-run
```

The test intentionally requires ARM32 Linux musl and ordinary default
features. Keeping its retained source outside automatic Cargo test discovery
preserves normal host builds. Runtime execution requires the bound S9 guest,
exact profile marker, live chain6 UIO quartet, and the matching private FIFO
peer; the executable alone is not a miner installation image.

The separate `s9_uio_production_hal_diag.rs` diagnostic observes the production
HAL mappings and VERSION registers without issuing the FIFO transaction.
The validated harness runs use synthetic hardware models. Their results establish no
physical ASIC hashing, calibration, power efficiency, flash compatibility,
or installation support for other Antminer models.

The earlier static-build and peer-control checkpoint
records build custody and in-memory checks; subsequent guest execution is a
separate validation milestone.


## S9 production receive-path component test

`bm1387_uio_dispatcher_v1_component.rs` extends the FIFO test through the
production receive-path helpers in `dcentrald/src/work_dispatcher_rx.rs` and
the chain-local work ledger. It reserves the first real work ID, delivers the
complete work packet through the default HAL, commits the work record, and
checks the modeled nonce against that record before building a `ValidShare`
and submitting it through the real Stratum V1 client on guest loopback.

The selected method also executes 14 assertion-bearing cases for chain
ownership, failed-send retention, work-ID reuse, stale-work boundaries,
duplicate handling, clean-job behavior, version selection, share fields, and
invalid hashes. These are 14 cases inside one test method. The executable lists
seven test methods because it also includes six existing ledger unit tests.

Stage the unchanged diagnostic as
`dcentrald/tests/bm1387_uio_dispatcher_v1_component.rs` in an isolated copy of
the daemon workspace, retaining
`dcentrald/tests/f04_oracle/bitcoin_oracle.rs`,
`dcentrald/src/work_ledger.rs`, and `dcentrald/src/work_dispatcher_rx.rs`.
From that workspace root, with the qualified ARMv7
musl compiler, archiver, and linker environment configured, build:

```sh
cargo test --offline --locked --profile ci-test \
  --target armv7-unknown-linux-musleabihf \
  -p dcentrald --test bm1387_uio_dispatcher_v1_component --no-run
```

Execution requires the matching production-RX guest profile and fixed-ID0
private FIFO peer. The test controls the helper sequence and local share
publication; it does not execute `WorkDispatcher::run`, the measured hardware
commit path, or the production daemon's complete startup flow. The peer's
known nonce proves software processing of that vector, not physical hashing.
The source remains outside automatic Cargo test discovery.

[Support DCENT_OS](https://d-central.tech/fund/)
