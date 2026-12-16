# DCENT_OS Qualification Receipts — Fleet Operator Playbook

> **Audience: the fleet operator running the dcent-fleet-controller.**
> This playbook covers the prerequisites, the pull model, cursor/replay
> semantics, the export ceremony, and the submission step for the T3
> qualification-receipts program. Facts trace to the public schema
> ([`TELEMETRY_RECEIPTS_SCHEMA.md`](TELEMETRY_RECEIPTS_SCHEMA.md)),
> `dcent-fleet-controller/src/telemetry.rs`,
> `dcent-fleet-controller/src/controller.rs`,
> `dcent-fleet-controller/src/httpd.rs`, and
> `dcentrald-api/src/routes/telemetry_receipts.rs` (file:line cited
> inline). Companion documents: the tester-facing
> [`TELEMETRY_TESTER_GUIDE.md`](TELEMETRY_TESTER_GUIDE.md) and the
> receive-side [`TELEMETRY_RECEIVE_PROCEDURE.md`](TELEMETRY_RECEIVE_PROCEDURE.md).

> **Key provenance (binding notice).** Receipt rows are signed by each
> device's own enrolled Ed25519 identity key; controller evidence packs
> are signed by YOUR controller operator Ed25519 key. Neither is a
> D-Central key, and neither signs release artifacts. Release-image
> signatures today use the TRANSITIONAL development beta key (published
> fingerprint — see [`KEY_CEREMONY_TEMPLATE.md`](KEY_CEREMONY_TEMPLATE.md));
> that notice rotates off when the production multi-custodian ceremony
> completes.

**Fund / support DCENT_:** https://d-central.tech/fund/

## 0. The model in one paragraph

Your controller PULLS; devices never dial out, and the controller phones
nothing but your fleet. Every receipt byte crosses your LAN as a
read-only GET through the controller's EgressGuard choke point
(`dcent-fleet-controller/src/telemetry.rs:1-9,245-252`). Receipts reach
D-Central only when YOU export a signed evidence pack and send it by an
explicit human act (email or issue). Receipts compute promotion-
*eligibility* only — never authority (C10-F2; `telemetry.rs:18-25`).

## 1. Enrollment prerequisites (identity keys)

1. **Devices must be enrolled.** `FleetController::pull_telemetry`
   requires the device's ENROLLED identity public key — the key retained
   at enrollment completion
   (`controller.rs:245-267` `record_enrollment`: "the VALIDATED CSR's
   identity pubkey is retained controller-locally as the T3 receipt
   verification anchor (never exported)"). A device with no retained
   enrollment anchor is refused with "device … has no enrolled identity
   key — cannot verify receipts" (`controller.rs:274-299`). An announce
   packet can never self-certify a device (spoof law, `enroll.rs:1-25`).
2. **Your controller operator key.** The evidence pack is signed with
   `OperatorSigner` (`dcent-fleet-controller/src/sign.rs:75-115`): built
   from a 32-byte seed from your protected store — the one place key
   material enters — and exposing `public_key_hex` (64 lowercase hex
   chars, safe to log/fingerprint). Record that public half now; the
   receiver will need it (§5). Print it without ever exposing the seed:

   ```bash
   dcent-fleet-receipts pubkey --operator-key /path/to/operator.seed
   # (toolbox wrapper: dcent receipts pubkey --operator-key …)
   ```

   The seed file holds the 32-byte seed as 64 hex chars (0600, from
   your protected store). The CLI reads it, uses it, and never prints
   it — only the public half ever appears.
3. **Egress posture.** `EgressPurpose::DeviceApi` permits LOOPBACK
   destinations only by default; a LAN fleet widens it explicitly to an
   operator-owned subnet in CIDR form (`egress.rs:6-8,47-52,82-86`
   `with_device_subnet`). Internet destinations are never dialed, and
   every refused attempt is counted (`forbidden_attempts` — the
   no-egress falsification test the program inherits).
4. **Durable intake (recommended).** The controller defaults to an
   in-memory intake; build it with
   `FleetController::with_telemetry_root(root)` to persist pid-keyed
   JSONL under `<root>/telemetry/` beside your `rollouts/` journal
   (`controller.rs:150,155-158`; `telemetry.rs:311-314,425-439`).

## 2. The pull model

Per device, `TelemetryIntake::pull_device` iterates the five receipt
classes and issues:

```
GET /api/telemetry/receipts?class=<class>&since_seq=<n>
```

The operator command for a pull (journal replay first, then every
anchored device in the inventory; unanchored/absent devices are skips):

```bash
dcent-fleet-receipts pull --root /var/lib/dcent-fleet \
    [--inventory inventory.jsonl] [--subnet 203.0.113.0/24] [--device ID]...
# (toolbox wrapper: dcent receipts pull --root … [--inventory …] [--subnet …] [--device …])
```

(`DEVICE_RECEIPTS_PATH`, `telemetry.rs:53,245-289,460-501`.) Device-side
answers mean exactly:

| Device answer | Meaning | Controller behavior |
|---|---|---|
| 200 | rows newer than the cursor | strict-parse, signature-verify, accept (below) |
| 404 | collect-consent OFF, or image predates the feature | recorded as a skip — the device stays a normal fleet member |
| 403 | transmit-consent OFF (two-step opt-in incomplete) | recorded as a skip |

Non-200s collapse to ONE skip per device per pull (the gating is
class-independent; `telemetry.rs:253-266,462-476`). Skips are not errors:
"a device without telemetry stays a normal fleet member"
(`telemetry.rs:447-450`).

Each accepted row is strict-parsed (`deny_unknown_fields`), shape-
validated including the NEVER-IN sweep (pool/wallet/stratum/hostname/
serial/mac families; `telemetry.rs:157-194`), and signature-verified
under the device's enrolled identity key before it is appended to the
pid-keyed JSONL (`telemetry.rs:366-445`).

The read-only summary is on the controller's own HTTP surface:
`GET /api/fleet/telemetry` renders per-class counts plus the per-SKU
eligibility lines with threshold deltas (`httpd.rs:365-410`). The
controller's HTTP surface is read-only renders only — four GET routes,
no writes (`httpd.rs:353-375`).

## 3. Cursor and replay semantics, in plain language

- **The cursor is yours, per (device, class).** After each pull the
  controller stores the highest `seq` it has seen for that device and
  class, and next time asks only for rows with a greater `seq`
  (`telemetry.rs:458-497,544-551`). The device serves from a bounded
  in-memory ring of the most recent 256 rows per class (schema §7) —
  its `coverage` block (`count`, `seq_max`, `seq_min`) is the loss
  window: if the device was off/pulled rarely enough that older rows
  left the ring, the gap shows there. The spool FILES stay on the
  device regardless (see retention law below).
- **Re-pulling is safe.** A row you already accepted, pulled again
  byte-identical, is an idempotent no-op — not an error, not a rewrite
  (`telemetry.rs:379-385`). Overlapping pull windows cost nothing.
- **Forged replays are refused and counted.** The same `seq` with
  DIFFERENT bytes is a replay forgery: refused and recorded in the
  intake rejections (surfaced on `/api/fleet/telemetry` as
  `rejections`); a row whose `seq` does not exceed the (pid, class)
  watermark is refused as a regression (`telemetry.rs:387-419`).
- **Retention law.** The controller NEVER deletes device spool files —
  the cursor is the only per-device state (`telemetry.rs:498-500`).
  Files on the device are the owner's property; purging them is the
  tester's local act (Tester Guide §6).
- **Working-set bound.** The in-RAM row mirror the summary/export
  surfaces read is capped (drop-oldest at 20,000 rows;
  `INTAKE_ROW_MIRROR_CAP`, `telemetry.rs:336,441-443`); the JSONL under
  the telemetry root is the durable record.

## 4. The export ceremony (explicit human action, signed pack)

When you decide to share evidence, export a pack — a LOCAL artifact;
sending it anywhere is your next human act, outside any DCENT_OS
component (`telemetry.rs:744-747`). The operator CLI is the real
command surface (it wraps `EvidencePack::export` literally, after
replaying the durable journal so no live controller is needed):

```bash
cargo build -p dcent-fleet-controller --bin dcent-fleet-receipts

dcent-fleet-receipts export --root /var/lib/dcent-fleet \
    --operator-key /path/to/operator.seed \
    --sku am1-s9 --out evidence-pack.json
# (toolbox wrapper: dcent receipts export --root … --operator-key … [--sku …] [--out …])
```

The underlying library call, for reference:

```rust
EvidencePack::export(&intake, &["am1-s9".to_string()], created_unix, &signer)
```

(`telemetry.rs:747-779`.) The pack (`dcent.telemetry.evidence-pack/v1`,
schema §8) contains: profile/schema, `kind: "controller"`, creation
time, the board-target filter (empty = all SKUs), the pid-keyed rows (no
device identifier anywhere — `telemetry.rs:759-764` re-validates every
row), the coverage attestation (per-SKU rollups recomputed with
threshold deltas and diversity gates, `telemetry.rs:811-843`), and the
fixed honesty attestation sentence — verbatim law:

> T3 telemetry-witnessed (self-reported). Rows are device-signed
> evidence pulled by the operator's own controller or exported by
> explicit human action; witnessed never means certified; no efficiency
> percentage is claimed.

The pack is signed with your controller operator key over the canonical
JSON of the payload (sorted keys, compact separators, no floats — the
byte-exact contract shared with the device and the Python verifier;
`telemetry.rs:71-115`).

**Self-check before sending.** Run the public receive-side verifier
yourself — the same command the receiver will run (§5 of
[`TELEMETRY_RECEIVE_PROCEDURE.md`](TELEMETRY_RECEIVE_PROCEDURE.md)):

```bash
py -3 tools/trust/verify_evidence_pack.py --pack evidence-pack.json \
    --pubkey operator-receipts.pub.hex
```

`--pubkey` accepts your `public_key_hex` (64 hex chars in a file) or a
PEM PUBLIC KEY file (`verify_evidence_pack.py:48-49,384-398`). Exit 0
means the pack you are about to send verifies cleanly.

Standalone testers without a controller export their own device-signed
pack from the device (`GET /api/telemetry/export-pack`, collect-consent
gated, signed by the device receipt key — single-signer law;
`telemetry_receipts.rs:1106-1140`; schema §8 `kind: "device"`). The
real tester command is `dcent receipts pack <miner-ip> --out
my-evidence-pack.json --pubkey-out device-receipt.pub.hex` (GET-only;
it probes the consent route first and refuses honestly when
collect-consent is OFF) — see the Tester Guide §7.

## 5. The submission step (pack goes to D-Central by explicit human act)

No DCENT_OS component transmits the pack. You send it yourself — an
issue on the public repo or email — including:

1. the evidence pack JSON file,
2. your controller operator PUBLIC key (the 64-hex `public_key_hex`
   or a PEM PUBLIC KEY file) — public halves only; never send key
   material, and never move the controller's seed off your protected
   store,
3. (device packs only) the tester's device receipt PUBLIC key, if the
   receiver is asked to re-run the per-row signature leg.

Tell the receiver to follow
[`TELEMETRY_RECEIVE_PROCEDURE.md`](TELEMETRY_RECEIVE_PROCEDURE.md); the
exact command they will run is in its §2.

## 6. Honest surface inventory (what exists today)

Everything above is landed library + HTTP surface, test-pinned
(`telemetry.rs:849-1102`). Be aware of the current shape when you plan
a pilot:

- The pull and the export are LIBRARY calls
  (`FleetController::pull_telemetry`, `EvidencePack::export`) — and
  BOTH now have real command surfaces: the Rust operator CLI
  `dcent-fleet-receipts` (`pull` / `export` / `pubkey` / `anchors`;
  `dcent-fleet-controller/src/bin/dcent_fleet_receipts.rs`, e2e-tested
  by `tests/receipts_cli.rs`) and the Python toolbox wrappers
  (`dcent receipts pull|export|pubkey`, plus the GET-only
  `dcent receipts pack` standalone-tester path). The CLI wraps the
  intake-level calls (`TelemetryIntake::pull_device` — the exact call
  `FleetController::pull_telemetry` drives) rather than constructing a
  live controller, so a one-shot command never binds the discovery
  listener. The controller's own HTTP surface stays read-only renders
  only (`httpd.rs:353-375`) and triggers neither. Drive scheduled
  pulls from your controller host integration; the CLI is the
  human-act surface.
- Consent on each device is the tester's/local operator's two-step act
  (Tester Guide §2); you cannot and must not try to push it — the
  consent keys are in the signed-push SAFETY DENYLIST
  (`denylist.rs:166-174,219-221,394-399`).
- **The device-side opt-in path (W9-D3, landed in source):** a local
  `POST /api/config` carrying `telemetry.qualification` (the exact
  engine shape — Tester Guide §2) is admitted strictly and fail-closed:
  the config surface validates the posted table with the consent
  ENGINE's own parser before persisting (one shape law — config is an
  admission surface, never a bypass), a consent-section write REPLACES
  the whole statement (omitting `transmit` is step 2 OFF; no stale
  sub-toggle survives), settings backups round-trip the section through
  config export/import, and the engine re-reads the live config table
  on every telemetry API call and 60 s sampler tick — so config POST →
  engine consent → receipts flow needs NO device reboot. The dashboard
  consent pane (Settings → Telemetry) performs the same POST and
  renders the device's verbatim answer; images built before the
  admission keep answering `400 Disallowed config keys: telemetry`,
  which stays a legitimate answer there. Until your fleet's devices run
  admission-carrying images, expect skips (404/403 rows in §2's table)
  rather than consent.
- The device_id→pid map is controller-local and never serialized into
  any export (schema §3). It is yours: it is how YOU can attest "3
  physical devices" even though the exported evidence shows only
  daily-rotating pids. Enrollment anchors persist controller-locally
  (`enrollment-anchors.json` under the telemetry root, 0600, public
  halves only — never in any pack; `dcent-fleet-receipts anchors`
  lists them and validates each one loudly).
- The device-side consent ENGINE, routes, strict parse, AND the
  config-surface admission for `[telemetry]` are landed
  (`dcentrald-api/src/rest.rs` `validate_telemetry_table` +
  allowlists; `dcentrald/src/config.rs` typed section). The controller
  side (pull, journal, anchors, export, CLI) is landed and verified
  against simulation.

---

*DCENT_ open-source trust tooling — D-Central Technologies.
Fund / support: https://d-central.tech/fund/*
