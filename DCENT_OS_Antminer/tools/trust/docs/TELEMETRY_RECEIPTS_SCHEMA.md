# DCENT_OS Qualification Receipts — Public Schema (v1)

This is the field-by-field schema the No-Telemetry statement promises:
every field an opted-in DCENT_OS device can emit or expose through the
qualification-receipts program, who sets it, and what a receiver can
conclude from it. Namespaces: `dcent.telemetry.receipts/v1` (receipt
rows), `dcent.telemetry.pull/v1` (read-only pull envelope),
`dcent.telemetry.evidence-pack/v1` (signed export).

Status: schema 1, implemented in-tree (wave 8, R6 design; Rust sources
`dcent-fleet-controller/src/telemetry.rs`, `dcent-fleet-sim/src/telemetry.rs`,
`dcentrald-api/src/routes/telemetry_receipts.rs`; Python receive-side
`tools/trust/verify_evidence_pack.py`). This document tracks schema 1 and
changes only by a new statement version (strengthen-only law,
`NO_TELEMETRY_STATEMENT.md` §4).

Audience: operators deciding whether to opt in, and anyone receiving an
evidence pack. Everything here is checkable in the published source; no
claim in this document depends on trusting D-Central.

> **Key provenance (binding notice).** Receipt rows are signed by the
> device's own enrolled Ed25519 identity key; evidence packs by the
> operator's controller Ed25519 key — neither is a D-Central key, and
> neither signs release artifacts. Release-image signatures today use the
> TRANSITIONAL development beta key (published fingerprint — see
> `KEY_CEREMONY_TEMPLATE.md`); that notice rotates off when the production
> multi-custodian ceremony completes.

## 0. Reading rules (apply to every structure below)

- **Strict parse, both ends.** Every named structure is parsed with
  `deny_unknown_fields`: a field not listed here is a refusal, never a
  pass-through. A missing field is a refusal. A field of the wrong type
  is a refusal.
- **No floats.** The grammar carries integers, strings, booleans, null,
  arrays and objects only. Float rendering differs across languages and
  receipts must stay verifiable forever. A float anywhere in signing
  bytes is a refusal.
- **Canonical JSON signing bytes.** Signatures run over the canonical
  JSON of the structure: object keys sorted, compact separators (`,`
  and `:`), no whitespace, printable non-ASCII as raw UTF-8, control
  characters as lowercase `\u00xx` escapes — byte-identical to Python
  `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
  and to the Rust `canonical_json`. Pinned golden vector (all three
  implementations and the test suites agree byte-for-byte):
  `{"b": 1, "a": [true, null, "x"]}` → `{"a":[true,null,"x"],"b":1}`.
- **Signatures.** Ed25519 (PureEdDSA), serialized as 128 lowercase hex
  characters. Receipt rows are signed by the device's enrolled identity
  key — the one established at enrollment, never one an announce message
  could self-certify. Evidence packs are signed by the controller
  operator key (controller packs) or the device receipt key (device
  packs).
- **Honesty label.** Every rendered conclusion from this data carries
  the label "T3 telemetry-witnessed (self-reported)" and never a
  percentage.

## 1. The receipt envelope — `dcent.telemetry.receipts/v1`

One row = one witnessed event, signed by the device. Wire shape (field
order is irrelevant; the set is not):

| Field | Type | Set by | Meaning |
|---|---|---|---|
| `schema` | integer | device | Grammar version. Must be `1`. |
| `profile` | string | device | Constant `dcent.telemetry.receipts/v1`. |
| `class` | string | device | One of the five classes in §2. |
| `seq` | integer | device | Monotonic counter, per (device, class), starts at 1. Replay defense hangs on this: a controller accepts a row only if its `seq` exceeds the highest it has seen for that (pid, class); an exact duplicate re-pull is idempotent; the same `seq` with different bytes is refused and counted as a replay forgery. |
| `unix` | integer | device | Emission time, seconds since the Unix epoch. |
| `board_target` | string | device | Control-board target the image was built for (e.g. `am1-s9`). This is the SKU key for rollups. |
| `hardware_recipe` | string | device | Hardware recipe identifier (`board-default` today). |
| `image.version` | string | device | Version string of the installed image. |
| `image.manifest_sha256` | 64 hex | device | SHA-256 of the installed release manifest — checkable against the public signed release artifacts. |
| `image.daemon_sha256` | 64 hex | device | SHA-256 of the installed daemon binary — the same digest the signed `*.runtime-image.json` pins. |
| `uptime_s` | integer | device | Seconds since the current boot at emission time. |
| `receipt_pid` | 32 hex | device | The rotating pseudonym of §3. The only row key that ever leaves the device. |
| `payload` | object | device | Class-specific content, §2. Free-form by grammar (extensible), but the producer emits only the documented fields, and every receiver re-runs the NEVER-IN sweep (§2.6). |
| `sig` | 128 hex | device | Ed25519 over the canonical JSON of every field above, excluding `sig`, under the device's enrolled identity key. |

**What is deliberately absent:** no device identifier, serial, hostname,
MAC, IP, pool, wallet, worker name, or per-chip identifier. The image
hashes are already-public artifact identities; `board_target` names a
board model, not a unit.

## 2. The five classes and their payload grammars

Size bounds apply to the serialized envelope; a receipt over its bound
is refused at record time (never truncated).

### 2.1 `boot_witness` — one per boot (bound 2048 bytes)

Emitted once per boot by the sampler. Current payload fields:

| Field | Type | Meaning |
|---|---|---|
| `phases` | array of `{name, started_ms, ended_ms}` | Boot-phase timeline (names are frozen enum labels from the boot-phase tracker). |
| `cooling_admission` | string | `fans_ok` or `fans_unverified`. |
| `watchdog_first_kick_ms` | integer | Watchdog behavior witness (0 today — no fabricated values). |
| `external_media` | `{mode, maturity_seen}` | External-media custody state; `not_implemented` until that route exists. |
| `ab` | `{job_id, boot_verified, physical_hashing_verified}` | A/B flip leg; nulls until an update job binds it. |
| `admission` | string | `route_admitted_mining` or `route_admitted_idle`. This is the field the rollup reads to count a boot as witnessed-mining (a separate, stricter counter than witnessed-boot). |

### 2.2 `update_transition` — update-path outcomes (bound 1024 bytes)

| Field | Type | Meaning |
|---|---|---|
| `stage` | string | Update stage that produced the row. |
| `outcome` | string | e.g. `applied` or `refused`. `refused` rows feed the refusal histogram. |
| `route` | string | `sysupgrade_ab` today. |
| `boot_id_bound` | boolean | Whether the row is bound to a saved boot observation. |
| `refusal_class` | string (when refused) | Frozen refusal category (e.g. `route_contract_refusal`). |
| `refusal_message` | string (when refused) | The verbatim frozen in-channel refusal literal — route-contract field evidence; these are DCENT_OS's own strings, never operator data. |
| `version_from`, `version_to` | string (optional) | Image versions on either side of the transition. |

### 2.3 `mining_health` — banded health snapshots (bound 512/2048/8192 by tier)

The consent dial inside step 1 (`health_tier` 0, 1 or 2) picks the tier;
higher tiers cost more bytes. All values are banded (§2.5) — the raw
number never leaves the device. The per-tier bound scopes the serialized
CLASS PAYLOAD (the JSON of the payload object itself); the other classes'
bounds scope the whole envelope. Envelope-scoping the mining_health
numbers was unsatisfiable as originally landed — the envelope's fixed
public legs (image hashes, pid, signature, key names) alone exceed the
tier-0 cap, so every tier-0 row was refused — the payload scoping makes
the documented caps real content caps while refusal stays fail-closed
(oversize rows are refused, never truncated).

- **Tier 0, daily:** `{tier: 0, window_h: 24, boots, mining_uptime_h_band,
  throttle_events, hw_error_count_band, temp_peak_band}`. The hw-error
  band is an honest `0` until a hardware error counter exists — the
  device does not fabricate counts.
- **Tier 1, hourly:** `{tier: 1, window_h: 1, watts_band, hashrate_band,
  temp_max_band_c, share_accept_band, share_reject_band}`.
- **Tier 2, per 60-minute window:** `{tier: 2, window_m: 60, samples:
  [{t_off_s, watts_band, hashrate_band, temp_max_band_c}]}`.

### 2.4 `tuning_convergence` — RESERVED (bound 1536 bytes)

No emission source exists yet (the autotuner has no session-summary
report). The class name is reserved so existing parsers keep working
when it arrives; enabling it in the consent list is refused at
consent-parse time today.

### 2.5 Banding laws (the unlinkability core)

- Watts: quantized to steps of at least 50 W.
- Hashrate: buckets of at least one-twentieth of nominal hashrate;
  band `1..n`, never `0` (0 means "absent", not "zero").
- Temperatures: bins of at least 2 °C.
- Counts (shares, errors): order-of-magnitude bands `0`, `1-9`,
  `10-99`, `100-999`, `1000-9999`, `10000+`.

Bands are why a receipt cannot double as a hashrate probe: the grain is
coarser than any per-device tracking would need.

### 2.6 `fault` — safety dispositions (bound 1024 bytes; at most 10 per day, then refused until the next day)

| Field | Type | Meaning |
|---|---|---|
| `source` | string | Emitting subsystem (e.g. `tune_guard`, `telemetry_spool`). |
| `event` | string | What happened (e.g. `divergence`, `spool_overflow`). |
| `disposition` | string | e.g. `open` or `resolved…`. A disposition containing `resolved` clears the safety count; anything else counts as unresolved and blocks the §5 eligibility gate. |
| `guard_state_at_trip` | object | Guard counters at trip time (banded/integer). |

The spool-eviction witness rides this class: `{source:
"telemetry_spool", event: "spool_overflow", disposition:
"drop_oldest_witnessed", guard_state_at_trip: {dropped_files: 1}}` —
loss is evidence, not silence (§7).

### 2.7 The NEVER-IN sweep

On top of the strict parse, both the producer and the collector sweep
every serialized payload (keys and values, lowercased) for the
identifier families `pool`, `wallet`, `stratum`, `hostname`, `serial`,
`mac`. Any hit is a refusal. The schema is also constructed so no field
could carry them (banded integers, frozen enums, public hashes) — the
sweep is the belt over that suspenders.

## 3. The pid rotation law

- `receipt_pid` = the first 16 bytes (32 hex chars) of
  `SHA-256(salt ‖ day ‖ device_id)`, where `day = unix / 86400` and the
  salt is fleet-scoped (from the enrollment CA) or device-local for
  standalone devices. The salt never leaves the device/spool root.
- Rotation is daily: the same device produces a different pid each day.
  Longitudinal correlation is bounded to the window the operator already
  owns.
- The device_id → pid map is controller-local, held in memory only, and
  never serialized into any export. Exports are keyed by `receipt_pid`
  alone.
- **Honest consequence:** a pid identifies a (device, day) pair, not a
  physical device. One device participating across several days yields
  several pids, so the "distinct testers" count in §5 is an upper bound
  on the number of physical devices. Adjudication (a human) owns the
  final reading; the label "self-reported" travels with every number.

## 4. Consent flags and their denylisting

Two-step, local-only, default OFF. Both live in the device's local
`[telemetry.qualification]` config table:

| Key | Type | Effect |
|---|---|---|
| `enabled` | boolean | Step 1 — collect-consent. Writes sealed local receipts only. Default `false`. |
| `classes` | array of strings | Which classes to collect. Subset of `boot_witness`, `update_transition`, `mining_health`, `fault` (`tuning_convergence` is refused — §2.4). Must be non-empty when enabled. |
| `health_tier` | 0, 1 or 2 | Mining-health granularity (§2.3). |
| `transmit.enabled` | boolean | Step 2 — transmit-consent. Exposes the read-only pull route. Default `false`. A separate flag, never a sub-toggle of step 1. |

- **Strict parse:** an unknown key, unknown/reserved class, out-of-range
  tier or duplicate class refuses the WHOLE subsystem — the previous
  (default-off) consent stays active and the reason is surfaced on the
  consent route. There is no partial enable.
- **How the table is written (config-surface admission, W9-D3):** the
  local `POST /api/config` with a `telemetry` top-level key persists the
  consent statement. ONE shape law: the config surface validates the
  posted `[telemetry.qualification]` with the consent engine's own
  parser (`TelemetryConsent::parse`) before anything is written, so an
  admitted config is always a shape the engine accepts — the config is
  an admission surface, never a bypass. A consent-section POST REPLACES
  the whole statement (never merges; `transmit` omitted = step 2 OFF).
  `[telemetry]` may carry only `qualification`; a present-but-empty
  `[telemetry]` is refused, and an ABSENT section is "no consent
  statement" (defaults-off, no error — not a malformed table). Settings
  backups round-trip the section through config export/import under the
  same law. The daemon's typed startup schema parses the section
  `deny_unknown_fields` (unknown keys park the daemon management-only —
  the documented fail-closed posture), and the engine re-reads the live
  config table on every telemetry API call and every 60 s sampler tick,
  so an accepted write applies without a reboot.
- **Denylisting:** both consent keys are in the fleet signed-push SAFETY
  DENYLIST (exact keys plus the `telemetry` and `consent` families),
  enforced controller-side and device-side. No fleet-wide telemetry is
  one signed push away; consent is a local, per-device, audited act.
- **Route gating:** collect-consent off → the receipts route answers
  404 (indistinguishable from an image without the feature);
  transmit-consent off → 403. `transmit=true` while `enabled=false`
  latches the route inert and surfaces a warning.
- **Transport:** the device initiates nothing. The controller PULLs the
  read-only route through its egress guard (operator subnet/loopback
  only). The receipt modules contain no outbound socket of any kind.

## 5. Diversity gates and the per-SKU rollup

The controller computes one rollup per `board_target` from accepted
rows. **Eligibility only — receipts are never authority**: no code path
leads from receipt evidence to a quality-rung flip or a feed mutation;
every rung change stays a human-adjudicated in-tree change.

| Gate | Threshold |
|---|---|
| distinct `receipt_pid`s | ≥ 3 |
| distinct image versions in `boot_witness` rows | ≥ 2 |
| healthy boots witnessed (`boot_witness` rows) | ≥ 10 |
| unresolved safety-class faults | 0 |

Counts are diversity-based (distinct pids and versions), never raw row
counts. Threshold deltas are rendered adjacent to any shortfall. The
two render shapes, verbatim:

```
am1-s9: T3 telemetry-witnessed (self-reported, 3 testers) — ELIGIBLE for
boot_witnessed adjudication (human owner decides; never automatic)

am1-s9: INSUFFICIENT — T3 telemetry-witnessed (self-reported, 2 testers)
needs distinct_image_versions:1, distinct_pids:1, healthy_boots:2
(threshold deltas: ≥3 distinct testers (have 2), ≥2 distinct image
versions (have 1), ≥10 healthy boots (have 8), 0 unresolved safety
faults (have 0))
```

`update_transition` rows with `outcome: refused` additionally build a
per-SKU refusal histogram keyed by `refusal_class`. No rendered surface
produces a percentage of any kind.

## 6. The pull envelope — `dcent.telemetry.pull/v1`

The controller GETs `/api/telemetry/receipts?class=<class>&since_seq=<n>`
(the only read surface). Response:

| Field | Type | Meaning |
|---|---|---|
| `profile` | string | Constant `dcent.telemetry.pull/v1`. |
| `schema` | integer | `1`. |
| `device_id` | string | Placeholder of 64 zeros on the daemon route. The controller keys devices by its own enrolled inventory identity, keeps that mapping local, and never exports it. |
| `class` | string | The requested class. |
| `since_seq` | integer | Echo of the cursor. |
| `rows` | array | Receipt envelopes with `seq > since_seq`, from the device's bounded per-class ring (256 rows). |
| `coverage` | object | Per-class `{count, seq_max, seq_min}` — the loss window (§8). |

## 7. Device-local storage (what the operator can read before anything leaves)

- Spool root: `/data/dcent/telemetry-receipts` by default; files are
  `<class>/<seq zero-padded to 12>.json`, one receipt per file, written
  by atomic rename, never clobbered.
- Caps: at most 2048 files and 8 MiB whole-spool. At the cap the
  OLDEST files are dropped, and each drop is witnessed by a signed
  `fault`-class `spool_overflow` receipt (§2.6).
- Per-class in-memory ring: 256 rows (the pull/export surface). The
  spool files remain the durable local record the operator can inspect
  at any time.

## 8. The evidence pack — `dcent.telemetry.evidence-pack/v1`

The only export path. A human act produces a signed file; no DCENT_OS
component ever transmits it. Wire shape: `{payload, sig}` where `sig`
is Ed25519 over the canonical JSON of `payload`:

| Field | Type | Set by | Meaning |
|---|---|---|---|
| `schema` | integer | exporter | `1`. |
| `profile` | string | exporter | Constant `dcent.telemetry.evidence-pack/v1`. |
| `kind` | string | exporter | `controller` (fleet export, signed by the controller operator key) or `device` (standalone tester pack from `/api/telemetry/export-pack`, signed by the device receipt key — single-signer: rows verify under the same key). |
| `created_unix` | integer | exporter | Creation time, seconds. |
| `board_targets` | array of strings | exporter | SKUs included (empty = all). |
| `rows` | array | exporter | Receipt envelopes, pid-keyed — no device identifier anywhere. |
| `coverage` | object | exporter | Controller packs: the §5 per-SKU rollups with threshold deltas and the diversity gates. Device packs: per-class `{count, seq_max, seq_min}`. |
| `attestation` | string | exporter | The fixed honesty sentence, verbatim below. A receiver should refuse packs whose sentence deviates. |

The fixed attestation sentence (label law):

> T3 telemetry-witnessed (self-reported). Rows are device-signed
> evidence pulled by the operator's own controller or exported by
> explicit human action; witnessed never means certified; no efficiency
> percentage is claimed.

## 9. Verifying a pack you received

```bash
py -3 tools/trust/verify_evidence_pack.py --pack evidence-pack.json \
    --pubkey operator-receipts.pub.hex          # 64 hex chars or PEM
# add --json for machine-readable output
```

The tool re-checks, fail-closed: the strict pack and envelope grammars
(unknown fields refused), the Ed25519 signature over the exact canonical
JSON bytes, the NEVER-IN sweep and device-identifier refusal on every
row, and the coverage attestation (the rollup is recomputed from the
signed rows and must match). It then renders the per-SKU lines of §5.
Exit codes: 0 verified, 1 refusal (reason printed), 2 usage error.
Per-row device signatures are verified at controller intake against
enrolled keys (controller packs) or by the single-signer law (device
packs); supply the device receipt public key to the Rust verifier if
you need that leg re-run independently.

---

*DCENT_ open-source trust tooling — D-Central Technologies.
Fund / support: https://d-central.tech/fund/*
