# DCENT_OS Qualification Receipts — Receive Procedure (D-Central side)

> **Audience: the D-Central operator receiving an evidence pack** from a
> fleet operator or standalone tester. This is the receiving procedure
> for `dcent.telemetry.evidence-pack/v1` packs: how to verify, what the
> render lines do and do not mean, the diversity gates in plain
> language, and the privacy duties on OUR side. Facts trace to
> `tools/trust/verify_evidence_pack.py`,
> `dcent-fleet-controller/src/telemetry.rs`, and the public schema
> ([`TELEMETRY_RECEIPTS_SCHEMA.md`](TELEMETRY_RECEIPTS_SCHEMA.md)).
> Companion documents: the tester-facing
> [`TELEMETRY_TESTER_GUIDE.md`](TELEMETRY_TESTER_GUIDE.md) and the
> operator-facing
> [`TELEMETRY_OPERATOR_PLAYBOOK.md`](TELEMETRY_OPERATOR_PLAYBOOK.md).

> **Key provenance (binding notice).** Receipt rows are signed by the
> submitting fleet's device identity keys; controller packs by the fleet
> operator's controller Ed25519 key; device packs by the tester's device
> receipt key. None of these is a D-Central key, and none signs release
> artifacts. Release-image signatures today use the TRANSITIONAL
> development beta key (published fingerprint — see
> [`KEY_CEREMONY_TEMPLATE.md`](KEY_CEREMONY_TEMPLATE.md)); that notice
> rotates off when the production multi-custodian ceremony completes.

**Fund / support DCENT_:** https://d-central.tech/fund/

## 1. What arrives, and what must come with it

A pack is one JSON file (`{payload, sig}`) plus the signer's PUBLIC key
(64 hex chars or PEM). Controller packs are signed by the operator's
controller key; device packs by the tester's device receipt key
(single-signer law: rows verify under the same key — schema §8). If the
submitter did not include a public key, ask for the public half only.
Never request private key material, and never accept it if sent.

## 2. The verification command

```bash
py -3 tools/trust/verify_evidence_pack.py --pack evidence-pack.json \
    --pubkey operator-receipts.pub.hex          # or device-receipt.pub.hex
# add --json for machine-readable output
```

(`verify_evidence_pack.py:43-49`; schema §9.) **Exit codes** (script
`:51`, `main` `:523-605`):

| Exit | Meaning |
|---|---|
| 0 | VERIFIED — every check below passed; the per-SKU rollup rendered |
| 1 | REFUSED — fail-closed; the refusal reason is printed (or in `--json` `result: REFUSED`) |
| 2 | usage error |

The tool checks, in order (`verify_pack`, `:408-511`):

1. pack shape is exactly `{payload, sig}` — unknown fields refused,
2. the Ed25519 signature over the EXACT canonical JSON bytes of
   `payload` (byte-exact with the Rust `canonical_json`; golden vector
   pinned: `{"b": 1, "a": [true, null, "x"]}` →
   `{"a":[true,null,"x"],"b":1}`),
3. the payload grammar `dcent.telemetry.evidence-pack/v1` — profile,
   schema, `kind` (`controller`|`device`), and the FIXED honesty
   attestation sentence; **a pack whose attestation deviates is
   refused** (`:456-461`),
4. every receipt row: strict `dcent.telemetry.receipts/v1` envelope
   (unknown fields refused), the NEVER-IN payload sweep
   (pool/wallet/stratum/hostname/serial/mac), and the device-identifier
   refusal (exports are pid-keyed; a `device_id`-shaped field anywhere
   is refused — `:184-207,215-247,463-471`),
5. the coverage echo: the per-SKU rollup is RECOMPUTED from the signed
   rows and must match the coverage the pack carries (`:473-483`).

A tampered byte anywhere above fails the signature or the echo — the
tamper negatives are test-pinned (`telemetry.rs:1012-1039`).

**Per-row device signatures** are not re-checked by this tool
(`:34-38,502-510`): controller packs' rows were verified at controller
intake against ENROLLED identity keys (the announce can never
self-certify); device packs are single-signer. If that leg must be
re-run independently, supply the device receipt public key to the Rust
verifier (`EvidencePack::verify`, `telemetry_receipts.rs:998-1014`).

## 3. What the render lines mean — and what they do NOT mean

On exit 0 the tool renders the per-SKU lines with the same semantics as
the Rust controller (`render_line`, `telemetry.rs:669-691` — this tool
replicates them so its lines ARE the controller's lines, `:250-337`):

```
am1-s9: T3 telemetry-witnessed (self-reported, 3 testers) — ELIGIBLE for
boot_witnessed adjudication (human owner decides; never automatic)

am1-s9: INSUFFICIENT — T3 telemetry-witnessed (self-reported, 2 testers)
needs distinct_image_versions:1, distinct_pids:1, healthy_boots:2
(threshold deltas: ≥3 distinct testers (have 2), ≥2 distinct image
versions (have 1), ≥10 healthy boots (have 8), 0 unresolved safety
faults (have 0))
```

Reading rules, binding on us:

- **ELIGIBLE ≠ promotion.** The eligibility flag is a candidate marker
  for a HUMAN owner. There is no code path from receipt evidence to any
  rung flip or feed mutation — pinned by the negative test
  `receipts_never_authority_no_promotion_path_exists`
  (`telemetry.rs:995-1010`). Any rung change stays a human-adjudicated
  in-tree change (schema §5). Do not treat an ELIGIBLE line as a
  decision; it is an input to one.
- **Witnessed ≠ certified.** T3 evidence is SELF-REPORTED by the very
  devices it describes; the signer can always lie about itself (R6 §6).
  The anti-spoofing layers (image-hash verifiability, enrollment sybil
  cost, replay defense, plausibility, diversity gates) raise the cost of
  deception — they do not eliminate it. That is exactly why the label
  says "witnessed", not "proven", and why the fixed attestation sentence
  ("witnessed never means certified; no efficiency percentage is
  claimed") is law on every pack (schema §8; R6 §6 labeling law).
- **No efficiency claims.** No rendered surface produces a percentage
  of any kind (schema §5); do not derive one from banded health data —
  the banding grain (≥50 W steps, ≥1/20-of-nominal hashrate buckets,
  ≥2 °C bins, order-of-magnitude counts; schema §2.5) is deliberately
  too coarse, which is also why a receipt cannot double as a per-device
  tracking probe.
- **INSUFFICIENT is information.** The threshold deltas render adjacent
  to any shortfall (C10-F4) — a pack at 2-of-3 pids is exactly the
  targeted-recruitment input the program wants, not a failure to
  discard. `update_transition` rows with `outcome: refused` additionally
  build a per-SKU refusal histogram keyed by frozen refusal class
  (schema §5; `telemetry.rs:610-619`) — negative evidence has its own
  channel.
- **Witnessed-boot ≠ witnessed-mining.** The rollup keeps the two
  counters separate (`admission` leg; `telemetry.rs:571-573,596-609`).
  Do not collapse them when quoting the row.

## 4. The diversity gates, in plain language

A SKU's rollup is computed from its accepted rows
(`SkuTelemetryRollup::compute`, `telemetry.rs:585-666`; mirrored
`verify_evidence_pack.py:255-308`):

| Gate | Threshold | Why |
|---|---|---|
| distinct `receipt_pid`s | ≥ 3 | breadth: multiple consenting participants, not one loud device |
| distinct image versions in `boot_witness` rows | ≥ 2 | the SKU boots across a version progression, not one snapshot |
| healthy boots witnessed | ≥ 10 | repetition, not luck |
| unresolved safety-class faults | 0 | a fault whose disposition does not contain `resolved` blocks the eligibility until resolved |

Counts are diversity-based — distinct pids and versions, never raw row
counts (`telemetry.rs:563-566`). The honest wrinkle you must carry into
every reading: **the pid rotates daily**, so a pid identifies a
(device, day) pair, not a physical device (schema §3). One device
participating across several days yields several pids — the "N testers"
figure is an UPPER BOUND on physical devices. The device_id→pid map
that would resolve it is controller-local by law and never exportable;
adjudication (a human) owns the final reading, and the label
"self-reported" travels with every number (schema §3, honest
consequence).

## 5. Privacy duties on the receiving side (binding on D-Central)

- **The pid is pseudonymous.** Do not attempt re-identification of
  devices or people from pids, image hashes, board models, timing, or
  any combination — not via pool-side statistics, not via anything
  else. The banding laws exist precisely to make the grain too coarse
  for per-device tracking (schema §2.5); our side must not try to undo
  that by correlation.
- **The device_id→pid map stays controller-local — by law.** Never ask
  an operator for it, never accept it if offered (schema §3; R6 §2
  tier 2). If a pack or a message contains device identifiers, that is
  a privacy incident: refuse the material, say so, and record it in
  `PRIVACY_REVIEW_LOG.md`.
- **Never request key material.** Public halves only. If private key
  bytes arrive, delete them and tell the sender.
- **Handle packs as the operator's voluntary evidence.** They chose to
  share it; the program's public promises (two-step consent, pid
  rotation, receipts-never-authority, human export —
  [`NO_TELEMETRY_STATEMENT.md`](NO_TELEMETRY_STATEMENT.md) v1.1 §2.5,
  `PRIVACY_REVIEW_LOG.md` #1) must remain true in our handling too:
  no consequences to non-participants, no recruitment pressure built on
  received data, and the self-reported label travels with every number
  we render downstream (scorecard, matrix, release notes).
- **Aggregate, don't amplify.** Per-SKU rollups and the refusal
  histogram are the intended read-outs. Coverage renders as witnessed-n
  OF the built SKUs with the unseen listed by name — never a percentage
  that hides the gap, and never an extrapolation from the reporting
  subset (R6 §7 objection 2).

## 6. After verification

1. Record the pack: file, submitter, `kind`, `created_unix`, the
   operator pubkey fingerprint (the tool prints
   `pubkey_sha256_fingerprint`; `--json` carries it machine-readable),
   and the rendered per-SKU lines.
2. Route the ELIGIBLE lines to the owning human for adjudication —
   eligibility is the input, the decision is theirs, and the trail
   should show the pack that produced it.
3. Anything refused (exit 1): reply to the submitter with the printed
   reason; do not debug around a refusal. The tool is fail-closed on
   purpose, and a pack that fails it is not evidence.

---

*DCENT_ open-source trust tooling — D-Central Technologies.
Fund / support: https://d-central.tech/fund/*
