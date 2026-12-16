# DCENT_OS Qualification Receipts — Tester Guide

> **Audience: the beta tester deciding whether to opt in.** This guide
> explains what the opt-in qualification-receipts program is, exactly how
> to turn it on and off, what it collects, what it never collects, where
> the files live, and what your participation earns. Every factual claim
> traces to the public schema
> ([`TELEMETRY_RECEIPTS_SCHEMA.md`](TELEMETRY_RECEIPTS_SCHEMA.md)), the
> published source (`dcentrald-api/src/routes/telemetry_receipts.rs`,
> `dcent-fleet-controller/src/telemetry.rs`), and the public
> [`NO_TELEMETRY_STATEMENT.md`](NO_TELEMETRY_STATEMENT.md) (v1.1). Nothing
> here depends on trusting D-Central — you can check every statement
> against the source and the files on your own machine.

> **Key provenance (binding notice).** Receipt rows are signed by your
> device's own locally generated Ed25519 receipt key; evidence packs are
> signed by your key (standalone tester pack) or your fleet operator's
> controller key (fleet pack). None of these is a D-Central key, and none
> of them signs release artifacts. Release-image signatures today use the
> TRANSITIONAL development beta key (published fingerprint — see
> [`KEY_CEREMONY_TEMPLATE.md`](KEY_CEREMONY_TEMPLATE.md)); that notice
> rotates off when the production multi-custodian ceremony completes.

**Fund / support DCENT_:** https://d-central.tech/fund/

## 1. What this program is — honestly

DCENT_OS is beta firmware. Before any model line can be called
field-proven, D-Central needs evidence that real boards boot and mine it
in the wild. The qualification-receipts program is how a consenting
tester provides that evidence:

- **Qualification evidence only.** Receipts record that a device booted a
  specific signed image on a specific board model and reached a healthy
  state, plus banded health snapshots and update outcomes (schema §1–§2).
- **Self-reported, and labeled as such.** A device is its own witness;
  the signer can always lie about itself. Every rendered conclusion from
  this data carries the fixed label "T3 telemetry-witnessed
  (self-reported)" and never a percentage (schema §0 "Honesty label";
  controller `telemetry.rs:734-736`).
- **Never authority.** Receipts compute promotion-*eligibility*
  candidates only. There is no code path from receipt evidence to any
  quality-rung flip or feed mutation; every rung change stays a
  human-adjudicated in-tree change (schema §5; pinned by the negative
  test `receipts_never_authority_no_promotion_path_exists`,
  `dcent-fleet-controller/src/telemetry.rs:995-1010`).
- **Never used to push anything.** No update, configuration, or control
  decision reads receipts. The program cannot throttle you, unlock
  anything, or change what your miner does.
- **Strictly optional.** Everything is default OFF. An untouched device
  emits nothing and exposes nothing (PRIVACY_REVIEW_LOG.md #1: "DEFAULT
  (both consent flags off): nothing").

The public promise this implements is in
[`NO_TELEMETRY_STATEMENT.md`](NO_TELEMETRY_STATEMENT.md) §1: "DCENT_OS
does not phone home" — and opting into this program does not change
that. With telemetry fully ON, your miner still makes **zero unsolicited
outbound connections**: it only answers read-only requests on your LAN
(device module transport law,
`dcentrald-api/src/routes/telemetry_receipts.rs:3-10`; the module
contains no outbound socket of any kind, statement §2.1).

## 2. The exact opt-in: two separate local consents

Both switches live in the device's local config table
`[telemetry.qualification]` and are **default OFF** (schema §4). Neither
can be set remotely: both keys are in the fleet signed-push SAFETY
DENYLIST (exact keys plus the `telemetry` and `consent` families),
enforced controller-side and device-side
(`dcent-fleet-controller/src/denylist.rs:166-174,219-221`) — consent is
a local, per-device, audited act.

**Step 0 — confirm your image carries the feature.** The code ships with
the next release train (statement v1.1, Drop 2 pending). Probe:

```bash
curl http://<miner>/api/telemetry/consent
```

- HTTP 200 → the feature is present (the consent route always answers on
  an image carrying the code, regardless of switch state).
- HTTP 404 → your image predates the feature (the route does not exist).

**The consent table the device's engine accepts.** The landed consent
engine strict-parses exactly this JSON view of the TOML section
(`TelemetryConsent::parse`, `telemetry_receipts.rs`):

```json
{
  "telemetry": {
    "qualification": {
      "enabled": true,
      "classes": ["boot_witness", "update_transition", "mining_health", "fault"],
      "health_tier": 0,
      "transmit": { "enabled": true }
    }
  }
}
```

- `classes` may be any non-empty subset of `boot_witness`,
  `update_transition`, `mining_health`, `fault`. `tuning_convergence` is
  a reserved future class and is **refused** (schema §2.4).
- `health_tier` is `0` (daily, coarsest), `1` (hourly), or `2`
  (per-60-minute windows) — schema §2.3. Tier 0 is the recommended
  default; higher tiers cost more bytes and granularity you may not want
  to share.
- **Strict parse:** any unknown key, unknown/duplicate class, or
  out-of-range tier refuses the WHOLE subsystem — the previous
  (default-off) consent stays active and the reason is surfaced on the
  consent route. There is no partial enable.
- **Step 1 — collect-consent** (`enabled` + `classes` + `health_tier`)
  writes local signed files; nothing can leave. **Step 2 —
  transmit-consent** (`transmit: {enabled: true}`) is a SEPARATE flag,
  never a sub-toggle of step 1, and only matters if a fleet controller
  should be able to read your receipts over the LAN. You do NOT need
  step 2 as a standalone tester: the local export path (§7) works with
  step 1 alone. `transmit=true` while `enabled=false` does NOT work:
  the route stays inert and the device surfaces a warning.

**HOW the table gets written (config-surface admission, landed in
source 2026-10-08 — W9-D3).** The write is an ordinary local config
POST; the daemon's config law admits the section strictly and
fail-closed:

```bash
curl -X POST http://<miner>/api/config \
  -H 'Content-Type: application/json' \
  -d '{"telemetry":{"qualification":{"enabled":true,
        "classes":["boot_witness","mining_health"],
        "health_tier":0,"transmit":{"enabled":true}}}}'
```

- The admission law is the ENGINE's own parser (ONE shape law): the
  config surface runs `TelemetryConsent::parse` on the posted
  `[telemetry.qualification]` before persisting, so anything the engine
  would refuse is refused at the write with HTTP 400 and its reason —
  unknown key, unknown/reserved class (`tuning_convergence` included),
  duplicate class, out-of-range tier, malformed `transmit`, or
  `enabled=true` with an empty classes list. `[telemetry]` may carry
  ONLY `qualification`; a present-but-empty `[telemetry]` is refused
  (omit the section entirely for defaults-off).
- A consent-section POST REPLACES the whole statement (never merges):
  the body IS the complete consent table. Omitting `transmit` means
  step 2 OFF — an earlier `transmit.enabled = true` does not survive a
  write that omits it.
- An accepted write applies WITHOUT a reboot: the engine re-reads the
  live config table on every telemetry API call and every 60 s sampler
  tick (the config cache is post-write-fresh). Re-check with
  `GET /api/telemetry/consent` after posting.
- Settings backups round-trip the section (`GET /api/config/export` →
  `POST /api/config/import`), validated by the same strict law.
- **Back-compat honesty:** images built BEFORE the config admission
  keep answering `400 Disallowed config keys: telemetry` — that refusal
  remains a legitimate answer on those images (the dashboard consent
  pane surfaces it verbatim). **Do NOT hand-edit
  `/data/dcentrald.toml` to add `[telemetry]`** on any image: on
  pre-admission images the strict loader does not know the section and
  the next daemon start falls back to management-only mode (mining
  disabled; config not lost); on admission images a hand typo is
  refused by the same strict laws above. Use the POST.
- Nothing else can record consent for you: no push, no controller, and
  no D-Central component may set it (DENYLIST law above). The
  dashboard's consent pane (Settings → Telemetry) performs this exact
  POST with the exact shape above and shows the device's verbatim
  answer.

**Route gating you can verify:** with collect-consent OFF, the receipts
route answers **404** — indistinguishable from an image without the
feature; with collect ON but transmit OFF it answers **403**
(`telemetry_receipts.rs`). Check your state any time:

```bash
curl http://<miner>/api/telemetry/consent
# → collect_enabled, classes, health_tier, transmit_enabled,
#   route_exposed, error (strict-parse refusals land here),
#   spool_root, device_receipt_pubkey, warning
```

## 3. What gets collected

The field-by-field authority is the public schema
([`TELEMETRY_RECEIPTS_SCHEMA.md`](TELEMETRY_RECEIPTS_SCHEMA.md)) — read
it before opting in. Summary with pointers:

| Class | What it witnesses | Fields (authoritative: schema) |
|---|---|---|
| `boot_witness` (1 per boot, ≤2 KiB) | your device booted image X on board Y and reached a healthy tick | §2.1 — boot-phase timeline, `cooling_admission`, watchdog witness (0 today), external-media state, A/B leg, `admission` (`route_admitted_mining` / `route_admitted_idle`) |
| `update_transition` (≤1 KiB) | update-path outcomes, refusals included | §2.2 — stage, outcome, route, boot binding, frozen refusal class + verbatim refusal literal (D-Central's own in-channel strings, never your data), version_from/to |
| `mining_health` (≤512 B / 2 KiB / 8 KiB by tier) | banded health snapshots at your chosen tier | §2.3 — tier 0 daily counts; tier 1 hourly bands; tier 2 per-60-min windows. All values banded (§2.5): watts in ≥50 W steps, hashrate in ≥1/20-of-nominal buckets, temps in ≥2 °C bins, counts as order-of-magnitude bands |
| `tuning_convergence` | RESERVED — no emission source exists yet | §2.4 — enabling it is refused at consent-parse time |
| `fault` (≤1 KiB, ≤10/day) | safety dispositions | §2.6 — source, event, disposition (`resolved…` clears; anything else counts unresolved and blocks the §5 eligibility gate), guard counters |

Every row also carries the common envelope fields of schema §1: schema
version, class, monotonic `seq`, time, `board_target` (a board model,
not a unit), `hardware_recipe`, the installed image's version +
`manifest_sha256` + `daemon_sha256` (already-public artifact identities),
`uptime_s`, your rotating `receipt_pid`, and the Ed25519 `sig`.

## 4. What is NEVER collected

- The NEVER-IN identifier families — **pool, wallet, stratum, hostname,
  serial, MAC** — are swept on every serialized payload (keys and values)
  at BOTH produce and collect time; any hit is a refusal (schema §2.7;
  enforced `dcent-fleet-controller/src/telemetry.rs:185-192`). Also never
  present: IP addresses, worker names, GPS/locale, per-chip identifiers,
  or your configured feed URL (R6 design §4, 
  dcentos-superiority-program/wave8/r6-t3-telemetry.md`).
- No stable identifier ever leaves the device. Exported rows are keyed by
  the rotating `receipt_pid` = first 16 bytes of
  `SHA-256(salt ‖ day ‖ device_id)`, rotating daily; the salt never
  leaves your spool root (schema §3; `telemetry_receipts.rs:221-231`).
  A pid identifies a (device, day) pair — not a physical device, not a
  person.
- The schema grammar carries only banded integers, fixed enums and
  public hashes; strict `deny_unknown_fields` parsing on both ends
  refuses any field that tries to ride along (schema §0).

## 5. Where the files live, and reading them before anything leaves

- Spool root: **`/data/dcent/telemetry-receipts`** by default (shown
  live on the consent route as `spool_root`;
  `telemetry_receipts.rs:57,1046`). One JSON file per receipt at
  `<class>/<seq zero-padded to 12>.json`, written by atomic rename,
  never clobbered (schema §7; `telemetry_receipts.rs:489-508`).
- Caps: at most 2048 files / 8 MiB whole-spool; at the cap the OLDEST
  files are dropped and **each drop is itself witnessed** by a signed
  `fault`-class `spool_overflow` receipt — loss is evidence, not silence
  (schema §2.6, §7; `telemetry_receipts.rs:500-507`).
- The files are plain JSON — read them with any tool before deciding to
  share anything (`cat /data/dcent/telemetry-receipts/boot_witness/
  000000000001.json`). The per-class pull ring holds the most recent 256
  rows per class; the spool files remain your durable local record
  (schema §7).
- Two sensitive files also live under the spool root:
  `device-receipt-key.ed25519` (your device's receipt signing key) and
  `receipt-ca-salt` (the pid salt) (`telemetry_receipts.rs:589-632`).
  Treat both as key material: never print them, never move them, never
  paste them anywhere. D-Central will never ask for them — we only ever
  need the PUBLIC half of the receipt key, and only if you send a
  device-signed pack (§6).

## 6. Turning it all off again

1. The off switch is the same consent table with `"enabled": false`
   (and `"transmit": {"enabled": false}`) — the same write path, the
   same honest current limit as §2 (until the config surface admits
   the section, a consent that was never recorded needs no undoing
   either). With both flags off the receipts route immediately answers
   404 again — indistinguishable from an image without the feature
   (§2 route gating).
2. The spool files stay on your disk (they are yours). Deleting them is
   an ordinary local file operation; nothing regenerates historical
   rows.
3. Nothing else needs undoing: with both flags off the sampler is a
   no-op, no route is exposed, and no outbound connection exists to
   close (PRIVACY_REVIEW_LOG.md #1).

## 7. Sharing your evidence (the only export path)

Nothing ever auto-sends. The single export path is a **human act** that
produces a signed, readable file (schema §8). The real tester command
(GET-only; it probes the consent route first and refuses honestly if
collect-consent is OFF):

```bash
dcent receipts pack <miner-ip> --out my-evidence-pack.json \
    --pubkey-out device-receipt.pub.hex
```

The raw route underneath it, for reference:

```bash
curl http://<miner>/api/telemetry/export-pack > my-evidence-pack.json
```

- Requires collect-consent ON (transmit-consent NOT required — this is
  the standalone-tester path; `telemetry_receipts.rs:1106-1123`).
- The pack is `kind: "device"`, signed by your device's receipt key
  (single-signer: rows verify under the same key), pid-keyed, and
  carries the fixed honesty attestation sentence (schema §8).
- Read every row in the pack before sending it anywhere — it is exactly
  the spool content of §5. Send it (or your fleet operator's
  controller-signed pack, if you run under a controller — see the
  [`TELEMETRY_OPERATOR_PLAYBOOK.md`](TELEMETRY_OPERATOR_PLAYBOOK.md))
  to D-Central only by an explicit act you choose (issue or email).
- The receiver re-verifies with
  [`TELEMETRY_RECEIVE_PROCEDURE.md`](TELEMETRY_RECEIVE_PROCEDURE.md);
  nothing is trusted on your say-so.

## 8. What you get in return

Your board model's evidence row moves. The per-SKU rollup computes
eligibility from accepted rows with diversity gates — ≥3 distinct
`receipt_pid`s, ≥2 distinct image versions in `boot_witness` rows, ≥10
healthy boots witnessed, 0 unresolved safety-class faults (schema §5;
`dcent-fleet-controller/src/telemetry.rs:67-69,651-654`). Counts are
diversity-based, never raw row counts.

Because your pid rotates daily, "3 testers" is an upper bound on
physical devices (schema §3, honest consequence) — a human adjudicator
owns the final reading, and the "self-reported" label travels with every
number.

The two render shapes, verbatim from the Rust render semantics
(`dcent-fleet-controller/src/telemetry.rs:669-691`):

```
am1-s9: T3 telemetry-witnessed (self-reported, 3 testers) — ELIGIBLE for
boot_witnessed adjudication (human owner decides; never automatic)

am1-s9: INSUFFICIENT — T3 telemetry-witnessed (self-reported, 2 testers)
needs distinct_image_versions:1, distinct_pids:1, healthy_boots:2
(threshold deltas: ≥3 distinct testers (have 2), ≥2 distinct image
versions (have 1), ≥10 healthy boots (have 8), 0 unresolved safety
faults (have 0))
```

Read those lines carefully, because they are the honest ceiling of what
participation buys:

- **ELIGIBLE for adjudication** — not promoted, not certified, not
  "proven". A human owner still decides every rung change; the
  eligibility flag is a candidate marker only (schema §5; R6 §6).
- **Witnessed-boot and witnessed-mining are separate counters** — a
  device that boots but never mines is witnessed-booted, not
  witnessed-mining (`admission` field, schema §2.1;
  `telemetry.rs:571-573,596-609`). The matrix keeps the distinction.
- **No efficiency claim is ever derived from this data** — the
  attestation sentence is fixed law: "witnessed never means certified; no
  efficiency percentage is claimed" (schema §8).
- Sub-threshold participation still helps: your `update_transition`
  refusal rows build the per-SKU refusal histogram (schema §5), and
  unresolved `fault` rows are negative evidence that blocks a SKU's
  promotion window until resolved — failures are more visible to us
  than silence (R6 §7 objection 2).

---

*DCENT_ open-source trust tooling — D-Central Technologies.
Fund / support: https://d-central.tech/fund/*
