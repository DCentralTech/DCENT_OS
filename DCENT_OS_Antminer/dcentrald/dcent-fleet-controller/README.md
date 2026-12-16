# dcent-fleet-controller

The no-cloud fleet stack's host brain (campaign 2026-10-05, wave1/a4
architecture, wave4 D5 + wave6d E4 Phase B + the 2026-10-11 P1/A8 fold).
Unlike cloud-tethered fleet managers, this controller runs entirely on the
operator's LAN with zero external network egress. Developed and tested end-to-end against `dcent-fleet-sim`
— zero live hardware — and PROVEN offline by `dcent-fleet-demo` (the P1
50-node evidence recorder; see "The P1 offline proof" below).

**Status: Phase B + A8 landed** (mTLS enrollment, staged rings, verified
feed mirror, receipts program, curtailment drill; staged for the Drop-2
"DCENT Fleet Tools" release).

## v0 components

- **Discovery intake** (`discovery.rs`): UDP listener for
  `dcentos.fleet-announce/v1` packets — the mDNS-style stand-in carrying
  the same identity fields the daemon's real announcer
  (`dcentos_discovery.rs`) puts on 224.0.0.251:5353. Real multicast is a
  later feature-gated module; the packet schema is the durable contract.
- **Inventory** (`inventory.rs`): device inventory with JSONL file
  persistence (append-only; no new external deps — SQLite is Phase B
  behind the same type).
- **Signed config push** (`envelope.rs`, `sign.rs`, `push.rs`): the
  `dcentos.signed-config-push/v1` artifact, mirroring the
  `dcentos.signed-channel-feed/v1` envelope shape — `{profile, payload,
  signature}` with an Ed25519 signature over the exact payload bytes
  (128 lowercase hex). Composition order IS the safety story: structural
  validation → **denylist gate before signing** → sign → self-verify →
  guarded fan-out.
- **THE SAFETY DENYLIST (C2-F1, CRITICAL)** (`denylist.rs`): an
  exhaustively enumerated `const` (92 exact fields + 34 family substrings
  — grown from the 67+28 wave-5 D5-F1 fold via the H2 cooling keys and
  the H5/H6 sweeps; every exact entry cites its daemon source) — voltage/V-f actuation, DVFS (the second voltage writer),
  immersion / supervisor enables, degraded-hardware / trust overrides,
  mining-on defaults, thermal ceilings AND thermal setpoints
  (`*_temp_c`, board/chip thresholds, hysteresis), HackerMode raw-access
  enables and ceilings, diagnostic skips, fan floors/caps/sequencing,
  watchdog/rollback fail-safes, power ceilings, override
  acknowledgements, PSU/GPIO polarity. Touching ANY of these fields is
  rejected at push-COMPOSITION time with a loud `SAFETY DENYLIST (C2-F1)`
  error naming every offending field, again at the controller's verify
  gate, and a THIRD time independently on the device (`dcent-fleet-sim`
  carries its own copy, pinned byte-identical by a cross-crate equality
  test). A fleet-wide rail-move must not be one push away.
- **Alerting** (`alerts.rs`): threshold rules on hashrate/watts/temps →
  operator-configured webhook, semantics ported from the toolbox's
  fail-soft alerting (delivery errors logged redacted and swallowed).
- **No-egress guard** (`egress.rs`): every outbound TCP connection goes
  through `EgressGuard`, which permits ONLY loopback device-API
  connections and the exact operator-configured webhook destination,
  refuses everything else before dialing, and counts all of it.
- **Qualification receipts intake + export** (`telemetry.rs`, wave 8/9):
  controller-PULL of signed receipt rows from consented devices into a
  durable pid-keyed journal, strict re-verification on pull AND on
  journal replay, enrollment-anchor persistence (public halves,
  controller-local, never exported), and the human-act evidence-pack
  export. See "No-cloud / no-telemetry posture" below — receipts never
  have authority and consent is never remotely settable. Operator CLI:
  `src/bin/dcent_fleet_receipts.rs` (`dcent-fleet-receipts`).

## No-cloud / no-telemetry posture (C2-F3)

The stack remains no-cloud: this controller phones nothing beyond the
operator's LAN devices and the operator's own webhook destination
(`EgressGuard` refuses everything else before dialing, and its counters
are the no-egress falsification test).

The opt-in qualification-receipts program is now LANDED (wave 8 R6
design + wave 9 wiring) and is exactly the **two-step opt-in model**
this README previously promised, not a departure from it:

- **Two-step local consent, default OFF.** Collect-consent and
  transmit-consent are SEPARATE flags on the device
  (`[telemetry.qualification]` in the device's local config; strict
  parse — any unknown key/class refuses the whole subsystem). Both
  consent keys are in the SAFETY DENYLIST above: **no signed push —
  and no controller component of any kind — can set or clear consent
  remotely.** A device with telemetry fully ON still initiates zero
  outbound connections; the receipts route only ANSWERS read-only
  requests on the LAN (collect OFF → 404, transmit OFF → 403).
- **Controller-PULL, never device-push.** The controller's
  `FleetController::pull_telemetry` / `TelemetryIntake::pull_device`
  pulls receipt rows from consented devices through the same
  `EgressGuard` DeviceApi choke point as every other device call
  (loopback default; an operator-supplied subnet widens it exactly
  like `with_device_subnet`). Devices without consent are skips, not
  errors. Pulled rows land in a durable pid-keyed journal
  (tampered/torn lines are hard-refused, never silently accepted).
- **Receipts never have authority.** Receipt evidence computes
  promotion-*eligibility* candidates only; there is no code path from
  receipts to any quality-rung flip or feed mutation (pinned by the
  `receipts_never_authority_no_promotion_path_exists` negative test in
  `telemetry.rs`).
- **Human-exported signed evidence packs.** Nothing auto-sends. The
  single export path is a human act — `EvidencePack::export` signs a
  readable, pid-keyed pack with the operator key; the operator
  key/seed enters only via a 0600 file from the operator's protected
  store and is never printed (only public halves ever appear).

### The receipts operator CLI (`dcent-fleet-receipts`)

`cargo build -p dcent-fleet-controller --bin dcent-fleet-receipts`

- `pull --root <DIR> [--inventory PATH] [--subnet CIDR] [--device ID]`
  — pull from every anchored device in the inventory into the durable
  intake (journal replay first, so pull/export work without a live
  controller).
- `export --root <DIR> --operator-key <SEED-FILE> [--sku SKU]... [--out FILE]`
  — write + sign the controller evidence pack (empty SKU list = all).
- `pubkey --operator-key <SEED-FILE>` — print the operator PUBLIC key
  (64 hex) receivers need for verification.
- `anchors --root <DIR>` — list the controller-local enrollment
  anchors (public halves only, 0600 file, never exported).

The `dcent receipts` toolbox command group wraps the same surface for
Python-side operators (`dcent receipts pack` is the standalone-tester
GET-only path; pull/export/pubkey wrap this binary). Sending any pack
to D-Central is always an explicit human act outside every DCENT_OS
component. Operator-facing docs:
`DCENT_OS_Antminer/tools/trust/docs/TELEMETRY_OPERATOR_PLAYBOOK.md`
(the Tester Guide and the public receipts schema live alongside it).

## Security model notes

- The operator signing key enters through `OperatorSigner::from_seed`
  exactly once (v0: operator host supplies it; Phase B: proper key store).
  Key material is never printed — `Debug` is redacted
  (bridge `UnitSecret` precedent).
- Device trust: every device owns an Ed25519 identity keypair
  (`device_id = hex(sha256(pubkey))`) and enrolls through the LANDED
  Phase B mTLS ceremony (HMAC-gated pairing window → validated CSR →
  operator-local CA leaf, `enroll.rs`/`pki.rs` — hand-rolled X.509/DER,
  no new dependencies) with CRL-based revocation enforced by the
  controller's `CertGate` before every device op. Pre-enrollment, the
  v0 trust root is the operator public key pinned at device
  construction; the envelope and denylist contracts are unchanged
  either way.
- Signature verification is `SignatureVerifier` trait-based; Ed25519 is
  the (workspace-locked, already-present) implementation.

## The P1 offline proof (`dcent-fleet-demo`)

`cargo run -p dcent-fleet-controller --features demo --bin dcent-fleet-demo
-- --out <DIR>` boots the controller + a 50-node simulator fleet entirely
on 127.0.0.1 and RECORDS the Drop-2 evidence bundle: discovery intake,
the full mTLS enrollment transcript, a benign signed push, the denylist
walls (composition refusals + the device wall catching a hand-signed
forbidden envelope), a 3-ring staged rollout over a verified feed drop
(journal receipts), the A8 curtailment drill (production ladder bars:
fleet-wide sleep asserted within the 10 s P1 bar, ~25 W floor,
reboot-persistent intent, ≤60 s restore), and the no-egress counters.
Exit 0 only if every assertion holds; `summary.json` carries the
verdicts. Reference recording: .

## Remains deliberately unbuilt (honest scope)

- SQLite inventory (the JSONL two-tier store is the shipped shape; SQLite
  would land behind the same `Inventory` type when a fleet outgrows it).
- Batch REVERT (rollout halts + per-device refusals are landed; one-shot
  fleet-wide rollback is not).
- Webhook ingestion of device-side events; Telegram/SMTP alert sinks
  (the operator-webhook sink is the shipped alert path); WS fleet API
  (the read-only REST dashboard API in `httpd.rs` is the shipped shape).
- Moving `dcentos.signed-config-push/v1` types into `dcent-schema`.
- Qualification receipts: the LANDED scope is the opt-in
  controller-PULL program + signed evidence-pack export described
  above. NOT built: any telemetry-fed automation (by design — receipts
  never have authority), and fleet-wide consent reporting beyond the
  per-device pull skips.

## Build/test

Members-only workspace crate (not in `default-members`):

```
cargo test -p dcent-fleet-controller -p dcent-fleet-sim
```

[Fund DCENT development](https://d-central.tech/fund/)
