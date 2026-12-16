# Runtime Hardware Ownership

**Status:** normative runtime boundary; offline-validated, hardware qualification pending
**Applies to:** I2C, controller buses, PSU transports, chain UARTs, FPGA/UIO registers, GPIO power
controls, and future hardware transports

## Decision

After the mining runtime starts, `dcentrald` is the only process allowed to discover, poll, or mutate
mining hardware. HTTP servers, MCP adapters, post-boot verification, IP reporting, dashboards, shell
helpers, and fleet agents are consumers of daemon-owned snapshots. They are not alternate hardware
drivers. Typed early-boot safety and lifecycle scripts may access hardware before the daemon exists;
ownership must be transferred, never overlapped.

This boundary is about protocol conversations, not just file descriptors. Linux serializes individual
adapter transfers, but it cannot preserve a controller command/reply sequence split across independent
processes. A nominally read-only receive operation can consume another owner's reply; a register-pointer
write can redirect the next read; a scan transaction can be interpreted as a command.

## Runtime topology

```text
physical hardware
  -> one dcentrald engine/HAL owner
       -> serialized protocol operations
       -> immutable telemetry/topology snapshots
       -> typed mutation broker (only where implemented)
            -> REST/dashboard/MCP/S99/fleet consumers
```

The direction is one-way. A consumer cannot fall back to `i2c-tools`, `/dev/i2c-*`, `/dev/mem`, a chain
UART, UIO, or a GPIO mutation when a snapshot is missing. Missing evidence is reported as unavailable
or failed; it is never repaired by silently creating a second owner. A sysfs pathname is not an
ownership exemption: AT24 EEPROM and hwmon reads backed by I2C can execute real bus transactions and
must be captured before service publication or routed through the owner. Only values proven to be
kernel-cached, side-effect-free, and independent of the owned protocol conversation may be consumed
directly.

## Rust panic and rail custody

The release daemon installs the crash hook before dispatch. Each registered owner attempts its
cut before panic diagnostics and process abort. Firstlight enters the same native owners.
The earlier S19k bootstrap validates the stock handoff and acquires its process lease before GPIO
or UART access. Cut-only admission authorizes shutdown. Simulation has a separate emulated backend.

| Dispatch | Rail custody on panic |
| --- | --- |
| Bm1396Native | BM1396 custodian |
| Bm1391Native | BM1391 custodian |
| C43Native | RG-17 gap for am1-s9se, am1-s9k. The ordinary asynchronous cutoff needs a running executor. |
| Am3BeagleBone | BeagleBone board-enable and ASIC resets |
| StratumProxy | External miner owns the hardware. |
| Tap | External miner owns the PIC and PSU while dcentrald dispatches work. |
| S19jHybrid | AM2 hybrid PWR_CONTROL owner |
| S17Hybrid | Native BM1397, GPIO907 raw high is OFF on the admitted S17/T17 compositions. |
| Serial | NoPic delegates to the classic AML peer where applicable. Direct BM1362 arms the AM2 hybrid peer. Native BM1398 uses the exact board recipe's GPIO907 OFF level after verifying the PS controller and raw value view. |
| StockFpga | Stock chain mask selects energized chains. The top-level dispatch currently parks. |
| StandardDaemon | RG-17 gap for am1-s9, am1-s9i, am1-s9j. The PIC16 heartbeat and system watchdog are delayed backstops. |

The native BM1397 and BM1398 owners confirm OFF and retain a GPIO direction descriptor before
the first energizing transaction. A panic fences further enables, stops watchdog feeding and writes
raw OFF through that descriptor. An in-flight writer rechecks the fence. The hook allows bounded
yields for that writer and makes a final OFF attempt. A kernel write can still block or fail. Only
the ordinary checked closeout can establish SafeOff and retire the armed handle. Fan duty stays
under its existing custody throughout.

Under Amendment A7, a configured pool starts mining on a qualified image once runtime interlocks
permit it. On a native Antminer image with a crash-cut gap, the owner must also grant `--accept-crash-cut-gap`.
Display the device, board revision, route, evidence class and image first, with this risk text:

> If the mining software crashes, this board may keep supplying power to the hashboards.
> I accept this risk for the displayed device and image.

The initial native inventory covers BM1397 `am2-s17p` (packaged as `am2-s17pro`), `am2-s17plus`,
`am2-t17` and `am2-t17plus`, and BM1398 `am2-s19pro`, `am2-s19`, `am2-t19`, `am2-s19a` and
`am2-s19plus`, including delegated and firstlight routes. Classify the five C43 and standard S9
tuples above by the owner that the image actually dispatches. Each gap stays in the release
inventory until the exact route has RG-17 cutoff evidence and the assembled image has RG-36 evidence.

The DS4432U policy covers Max 2.2/102, Ultra 0.11/201/202/203/204/205, Supra 400/401 and
NerdAxe 4004. Require `--accept-ds4432u-risk` and show the crash warning above with the
additional electrical risk.

> Core voltage may exceed the requested value. Software has not verified the actual rail voltage
> or a reliable cutoff on this revision.

The following sequences describe the WP-26a firmware. None is a physical cutoff receipt.

| ESP route | PCB revisions | First active EN after scoped boot admission | Final voltage writer |
|---|---|---|---|
| Bitaxe Max | 2.2, 102 | GPIO10 LOW before the first OUT0 command | DS4432U OUT0 |
| Bitaxe Ultra | 0.11, 201, 202, 203, 205 | GPIO10 LOW before the first OUT0 command | DS4432U OUT0 |
| Bitaxe Ultra | 204 | OFF preload only. The externally powered rail may stay live. | DS4432U OUT0 |
| Bitaxe Supra | 400, 401 | GPIO10 LOW before the first OUT0 command | DS4432U OUT0 |
| NerdAxe | 4004 | GPIO10 LOW before the first OUT0 command | DS4432U OUT0 |

On these routes the firmware holds the registered reset LOW before identity discovery.
Unresolved identity leaves EN and LDO unbound. Only a confirmed stock DS pin can receive the
HIGH OFF preload. The panic hook sees polarity before its GPIO is published.
The claimed owner's device, printed revision, running digest and mining route must match the
stored grant. The acknowledged constructor verifies and configures INA260 before creating
a writable DAC. Normal bring-up releases the GPIO permission, takes the EN action above,
writes the guarded DAC and then releases ASIC reset.

Revocation closes the same lock held for final OUT0 and UART work writes. The supervisor holds
reset, kills dispatch and attempts the existing regulator, GPIO and applicable expander/LDO OFF
actions before completing the request. If the reset write fails, the guard stays closed,
the owner retries and the API cannot acknowledge completion. On DS the DAC cannot command power off. Loss of the
input current or power sample cuts mining. If the NVS tombstone and grant erasure both fail,
the supervisor retries persistent withdrawal while permission stays closed. A power loss before
either write commits can leave the previous on-flash decision intact.
The panic hook drives the confirmed OFF level.
Hardware testing must establish actual VCORE and cutoff on each revision.

TPS546 and BM1396 use their own route classifications. WP-24d and the ESP owner bind each grant
to the device, revision, route, image digest and risk version. It survives an ordinary reboot.
A changed binding requires fresh affirmative consent. Pool configuration, generic acknowledgements
and fleet defaults confer no consent. Admission still checks PSU readiness, thermal and other
on-device interlocks. Freeze F waits until the required A7 families mine.

## Nano 3S SDK service

The Nano 3S kernel and service use a separate process tree from the Rust daemon. RG-17 remains open for N_MM1v1_X1/MM319. Its registered participants are:

| Process | Authority | Emergency action |
| --- | --- | --- |
| `core_miner` | Issues the usable Stratum job lease. | Withdrawing a job fences the ASIC. Unexpected child exit revokes the manager grant and requests rail-off. |
| `asic_miner` | Sends UART work when the core job and manager grant match. | The manager withdraws the grant and requests rail-off on unexpected exit. |
| `mm_miner` | Admits the pool job and requests rail enable from its guardian. | The independently running `dcent-cutoff` detects closure or loss of the manager heartbeat, attempts rail-off and holds the service lock while feedback is unknown. |
| `dcent-cutoff` | Owns the exclusive lock and executes the enable transaction. | If contact is lost, the manager makes a separate emergency board cutoff and inhibits restart. |

The SDK can command EN_HASH. Its board description labels IO29 PGOOD and does not specify the rail domain or off threshold. The release backend reports load-side feedback as unknown, so the guardian withholds enable. The crash-gap consents for BM1397, BM1398 and DS4432U do not apply. The combined service must demonstrate loss-of-owner behavior on the named candidate before WP-16 can close the row.

## Cooperative fabric leases

`dcentrald-fabric-lease` provides the shared Linux ownership primitive for integrated I2C paths. A
physical fabric has one sealed identity: numbered kernel adapters use `linux-i2c-N`, while topology-only
wires use named ledger entries such as the fixed AM2 PSU GPIO fabric. The HAL composes this OS lease with
its process-local allocation registry; neither layer substitutes for the other.

The lease is a nonblocking `flock` on a stable root-owned file below
`/run/dcentos/hardware-locks`. Secure descriptor-relative creation rejects symlink substitution,
hardlinks, unexpected inode types, insecure modes, and wrong ownership. The descriptor is close-on-exec,
the lock file is never removed, and release occurs by closing the final descriptor. Raw wire operations
also validate the creator PID so a forked child cannot use copied handle state.

Service preparation reserves before hardware mutation and tracks clean, mutated, active, and quarantined
states. Clean aborts release authority; mutation failures, worker panic, unresolved controller state, and
unexpected active drops retain the OS lease in quarantine while the process is alive. Process death
necessarily releases `flock`; this is crash exclusion, not proof that rails or protocol state are safe.

Release profiles use `panic = "abort"`, so a worker panic can terminate the process before Rust `Drop`
retains the in-memory quarantine and necessarily releases the kernel lock. Shipped supervisors now close
that gap conservatively: before every daemon launch they synchronize an unresolved-session marker on a
proven writable persistent filesystem, and every exit promotes it to a crash latch. A normal stop,
expected status zero, watchdog reboot, forced kill, or unexpected exit is not accepted as physical
SafeOff evidence. Later `S82dcentrald` admission fails closed until an operator resolves the state.

The persistent marker is a crash-surviving admission fence, not the final disposition design. It is not
bound to individual fabrics, allocations, rails, or typed SafeOff receipts, so it cannot safely authorize
automatic recovery. REST, gRPC, CGMiner, dashboard, MCP, and daemon recovery callers therefore preserve
the live owner or report the guarded supervisor refusal rather than claiming a restart was scheduled. The
interim resolver requires manual AC/rail verification and deliberate marker removal. A durable typed
mutation-disposition journal remains required before unattended process replacement can resume.

System reboot is a transfer of authority, not a hardware-disposition receipt. The REST API synchronously
asks init to reboot before returning typed `202 Accepted`; spawn failure or nonzero command status returns
typed `503 Service Unavailable`. It does not own a second timer, sysrq, forced-reboot fallback, or any
blocking audit/sync work before transfer. PID 1 is the sole terminal escalation owner: it captures and arms
one 60-second absolute monotonic deadline before console output or orderly shutdown, creates the watchdog
thread before best-effort sysrq preparation, retries the same deadline across `EINTR`, and falls back
without restarting the budget. At expiry, immediate sysrq `b`/`o` precedes raw `reboot(2)`. This bounded
liveness policy can still reboot with unknown physical rail/fabric disposition; API acceptance means only
that init accepted authority, never that teardown completed safely.

Persistence is intentionally fail closed. The helper accepts only a small allowlist of writable persistent
filesystem types and rejects tmpfs, overlay, squashfs, unknown filesystems, and read-only mounts. This can
make images without a proven persistent `/data` unavailable rather than unsafe. The current marker is also
stored in the active image's `/data`: Zynq slot-local state and rollback to an older image can bypass it.
Cross-slot/backing-store binding and rollback-aware enforcement remain release blockers.

This boundary is cooperative and requires every owner to see the same `/run` mount and inode. It does not
stop a privileged program that ignores the protocol. Current integration covers HAL kernel/devmem raw
access, serialized services, AM2 PSU GPIO/MMIO, hybrid adapter preparation, and standalone S9 PIC
inspection. The AM2 hybrid's post-publication AT24 identity reads are also service-owned: AM2 topology
resolves the endpoint, worker policy requires that it be write-protected, and the worker reads exactly
32 bytes through the bound kernel `at24` endpoint without `I2C_SLAVE[_FORCE]`. Generic raw write/read
surfaces remain denied, and an S9 service with no AT24 policy cannot use the operation at PIC addresses.

Amlogic NoPic runtime management is now service-owned as well. An opaque admission proof requires an
exact SKU-qualified identity, a recognized chain UART, and checked GPIO439-441 plug topology before it
can construct the retained bus-1 power/thermal owner or fan owner. The same worker serializes typed APW
enable writes and direct `I2C_RDWR` LM75 repeated-start reads; it never selects an endpoint with
`I2C_SLAVE[_FORCE]`. LM75 decoding preserves the signed raw big-endian value divided by 256. Chassis-wide
power admission requires inlet and outlet coverage for every plug-detected populated slot, and startup
must obtain that coverage before the first ASIC probe. Cooling ownership, watchdog admission, and the
PSU guard all precede GPIO437/APW energization. Shutdown latches a terminal management-fabric transition,
drains the global mutation gate, and obtains checked GPIO437 SafeOff before watchdog disarm. Generic
`am3-aml`, unsupported native BM1366 NoPic startup, and ownerless REST recovery mutations fail closed.

Other bus-backed AT24/hwmon paths, AM3-BB probes, stock-FPGA IIC, and research executors remain explicit
migration debt; therefore DCENT_OS still does not claim system-wide hardware containment. The retained
Amlogic service also lacks an explicit close/drain/join receipt, and fan tach polling still creates
bounded per-sample threads rather than using a retained actor.

The stock-S9 lane now has an **offline-only, NOT-ADMITTED** ownership boundary. A move-only declared-route
token requires explicit stock dispatch, exact `am1-s9`/Zynq/BM1387/PIC16F1704 identity, the
`StockFpga`/`StockDma` overlay, V1-only pools, the explicit nonce-correlation beta gate, and passthrough.
A separate pure plan assesses a read-only C5 `HARDWARE_VERSION`, exact clean-image chain-UIO absence,
one of the kernel-reported `0x0F/0x1F/0x3F000000` DMA layouts, and inherited DMA-register agreement.
Those inputs are forgeable evidence data, not authority. The HAL live receipt has private construction
and must own one real cross-process `stock-s9-fpga-iic` lease; no issuer exists. Stock firmware exposes
PIC access only through `IIC_COMMAND` and instantiates no Linux I2C adapter, so this topology has its own
canonical lease identity rather than guessing `linux_adapter(0)`. `StockMiner::new` requires both tokens,
the top-level constructor is absent, and missing thermal supervision remains `NotReady`. Thus no new MMIO,
IIC, DMA, voltage, work, or mining authority is claimed by this checkpoint.

## Enforced boundaries

- Dashboard temperature polling consumes `/api/status`; the dashboard process has no background I2C
  thread.
- IP reporting publishes process/network/mining data and does not probe controllers.
- MCP preserves legacy raw-hardware tool names for compatibility, but I2C, devmem, GPIO, fan mutation,
  board-control, and chain-UART operations fail closed. Fan, temperature, and PIC reads consume daemon
  endpoints where those snapshots exist.
- `S99verify` is a transitional proof consumer. It uses the daemon status API, side-effect-free kernel
  sysfs telemetry, and a legacy state-snapshot path; missing controller, thermal, or no-nonce evidence
  fails the corresponding proof rather than probing live hardware. The legacy state path currently has
  no production publisher, so those proof fields remain explicitly unsupported until the typed snapshot
  model below is implemented.
- REST raw-I2C and topology-scan compatibility routes return `501` without touching hardware. PSU
  diagnostics consume the published power snapshot. Normal fan and smart-PSU mutations remain
  unavailable until typed runtime brokers exist. Amlogic recovery enable and disable both refuse because
  a request-time handler cannot mint or replace the engine-retained management owner and terminal fence.
  Raw research bodies are feature-gated, private, and unmounted from the normal router.
- The S9 research shell and standalone raw-hardware Python/shell tools remain source artifacts, but a
  common post-build step removes them from every normal product rootfs after packages and overlays are
  composed.

## Release composition

`board/common/prune-runtime-research-tools.sh` is appended to every product defconfig's
`BR2_ROOTFS_POST_BUILD_SCRIPT`. This placement is deliberate: pruning before rootfs overlays would let a
later shared overlay reinstall the executors. The script removes the whole research-only namespace,
canonicalizes and validates `TARGET_DIR`, requires rootfs sentinels, and rejects symlinked delete-path
components.

The `dcentos-tools` Buildroot package now installs only the dashboard and MCP adapters. `i2c-tools` is
disabled in normal product composition. Source files under the Zynq research overlay are retained for
offline tests and protocol archaeology; their presence in Git does not imply runtime availability.
Zynq still carries BusyBox `devmem` for typed pre-daemon boot-lifecycle dependencies. Login profiles,
web/MCP adapters, and normal REST routes do not invoke it; removing that final binary dependency requires
a dedicated early-boot helper and hardware qualification.

For the three release lanes that emit a final-rootfs ownership ledger, both the board post-build script
and the final common prune are recorded as ordered, byte-hashed mutators. The ledger binds declarations
and final bytes; it does not prove causal execution. Extending this evidence to the remaining product
lanes is separate release-engineering work.

## Required snapshot model

The current status/power/PIC surfaces are transitional. The durable API should publish four typed,
timestamped models:

1. `ThermalTelemetrySnapshot`: logical sensor/chain, source, temperature, sample time, freshness,
   confidence, and error.
2. `ControllerTelemetrySnapshot`: controller family, discovery-issued endpoint identity, firmware,
   observed mode, health, freshness, and last error.
3. `PsuTelemetrySnapshot`: model/transport, output state, voltage/current/power/temperature, watchdog
   state, freshness, and provenance.
4. `HardwareTopologySnapshot`: devices discovered during engine initialization from the platform
   manifest; query-time scans are not topology discovery.

Snapshots must be atomically replaced or published on watch channels. Consumers must enforce freshness
budgets and distinguish measured, modeled, inferred, missing, and unsupported values.

## Repair and manufacturing mode

Raw access belongs in a distinct recovery/repair environment, not the normal runtime image. The shared
lease primitive now exists, but a complete repair transition does not. Before any future raw executor
starts, an explicit transition must:

1. stop mining and prove safe rail/fan/watchdog state;
2. stop and join all daemon hardware actors;
3. acquire a cross-process hardware-owner lease;
4. bind operations to a platform manifest and discovered endpoints;
5. record the operator, operation, target, input digest, and result;
6. release ownership before normal runtime can restart.

There is no mounted recovery route or unsafe escape variable in the normal image. Until the stopped-daemon
lifecycle, safe-state evidence, and target-bound repair authority exist, standalone raw mutators remain
unshipped.

## Host review of a native crash-cut gap

WP-29 proposes the following contract for WP-24d and the API owner. An image with a verified installed manifest, a resolved local hardware identity and an active crash-cut gap may advertise `crashCutGapProtocol=dcentos.crash-cut-gap/v1` in system info. The running-image service exposes `GET /api/mining/crash-cut-gap` over verified HTTPS. The response contains the schema, device_id, board_target, revision, route, owner, image_sha256, risk_version, evidence_class, gap, accepted and a fresh challenge. The host shows the subject and hazard and takes the revision printed on the controller.

The dedicated POST takes an owner bearer session, the returned binding and challenge, and either `--accept-crash-cut-gap` or `--revoke-crash-cut-gap`. Recheck the signed installed binding and actual owner under the admission lock, including at startup and after configuration changes. Consume the challenge once. After persisting the decision return HTTP 200 with the exact binding and accepted boolean. A changed image, owner, route, device, revision, evidence class or risk version invalidates the grant. A matching receipt records consent only. Keep the independent physical interlocks active.

## Verification

`scripts/test_runtime_hardware_ownership.py` pins the source and release-composition boundary:

- no raw I2C, devmem, GPIO, fan-one-shot, or chain-UART path in long-lived adapters;
- both AM2 hybrid EEPROM call sites use the retained service, the kernel-owned AT24 read performs no
  `set_slave`, topology/policy failures are terminal, and the legacy post-service sysfs helper is absent;
- no request-time parallel transport in normal REST handlers, and recovery bodies remain feature-gated
  and unmounted;
- S99 verification is report-only and fails missing evidence without transport fallback;
- every product defconfig runs the symlink-safe common prune as its final post-build stage;
- a composed-rootfs fixture removes unknown/ignored future executors while preserving unrelated files;
- the runtime package and shell aliases cannot reinstall raw research tools.

The fabric-lease gate additionally pins stable-file security, close-only release, topology-ledger
uniqueness, reserve-before-mutation ordering, process revalidation at every integrated raw wire entry,
quarantine retention, fork/exec behavior, SIGKILL release, and standalone-inspector composition. Host
tests and ARMv7/AArch64 musl checks cover the primitive and current consumers. The AT24 simulator pins
the exact offset-zero/32-byte transaction, S9 empty-policy refusal before wire, generic write/read denial,
deadline refusal, Linux `EIO` readiness classification, and non-recovery policy errors. These are offline
proofs; Linux 3.14 target behavior and electrical safety after owner death still require hardware
qualification.

The Amlogic ownership slice additionally pins exact identity parsing, generic-marker refusal, checked
plug topology, one retained bus-1 service, typed APW and LM75 operations, signed fractional temperature
decoding, all-populated-slot coverage, concurrent bounded tach sampling, pre-energize cooling/watchdog/
guard ordering, startup coverage before ASIC probing, and terminal management plus global-mutation
barriers before watchdog disarm. This remains offline evidence: no Amlogic miner, rail, LM75 endpoint,
GPIO polarity, fan tach, brownout, or watchdog reboot was exercised.

`scripts/test_amlogic_boot_safe_state.sh` also pins the API-before-acceptance authority transfer, absence
of daemon-side escalation, watchdog-before-I/O ordering, absolute monotonic deadline behavior, and
sysrq-before-raw-reboot terminal order. Fifteen PID-1 tests, 631 API library tests, and ARMv7/AArch64 musl
checks cover the current implementation. These are source and host proofs, not a request-bound SafeOff
receipt or live watchdog-reboot qualification.

`scripts/test_dcentrald_crash_restart_policy.sh` additionally exercises the canonical session-latch
self-test and statically pins all seven shipped supervisors, all thirteen product defconfigs, persistent
admission ordering, expected-zero retention, and refusal propagation through dashboard, MCP, REST, gRPC,
CGMiner, and daemon recovery policy. It is offline evidence only; no filesystem power-loss campaign,
watchdog reboot, slot transition, or physical rail measurement has yet qualified the latch.

The test is invoked by `scripts/ci_offline_gates.sh`. Hardware validation remains separate and requires an
explicitly authorized bench target.
