# DCENT_OS Privacy Review Log

Every privacy-relevant change to what DCENT_OS collects, stores, exports, or
exposes gets a numbered entry here BEFORE it merges. Entries are append-only;
an entry may be superseded by a later entry but never edited away. The
companion public artifact is [`NO_TELEMETRY_STATEMENT.md`](NO_TELEMETRY_STATEMENT.md)
(strengthen-only versioning law in its §4).

**Fund / support DCENT_:** https://d-central.tech/fund/

> **Key provenance (binding notice).** Signatures discussed in this log are
> device-identity and operator-controller Ed25519 keys (telemetry program) —
> not release-image keys. Release signatures today use the TRANSITIONAL
> development beta key (published fingerprint — `KEY_CEREMONY_TEMPLATE.md`)
> until the production ceremony completes.

Entry format: what changed / what a device can emit or expose after the
change / consent + transport posture / identifier analysis / countermeasures
with their enforcement points / residual risk + honest label.

---

## #1 — 2026-10-08 — T3 qualification-receipts program (wave 8 / P4, R6 design)

**What changed.** Opt-in qualification receipts landed in-tree:
device-side spool + consent-gated read-only route
(`dcentrald-api/src/routes/telemetry_receipts.rs`), fleet-sim device model
(`dcent-fleet-sim/src/telemetry.rs`), and the controller-PULL collector with
signed evidence-pack export (`dcent-fleet-controller/src/telemetry.rs`).

**What a device can emit or expose after the change.**
- DEFAULT (both consent flags off): nothing. The receipt sampler is a no-op
  and the receipts route answers 404 — indistinguishable from an image
  without the feature.
- `collect_consent` on: LOCAL files only (JSONL rows under the daemon data
  dir), Ed25519-signed per row. Still zero network surface change.
- `+transmit_consent` on: the device ANSWERS `GET /api/telemetry/receipts`
  on the LAN API with already-collected rows. The device still initiates no
  connection, ever.

**Consent + transport posture.** Two-step, local-only, default-off. Both
consent keys are in the fleet signed-push SAFETY_DENYLIST (7 new exact keys +
2 new families `telemetry`, `consent`; 92 exact + 34 families after this
change), byte-identical across controller and sim copies. Transport is
controller-PULL through the EgressGuard (`DeviceApi` purpose — loopback /
operator subnet only); the receipt module contains no outbound socket
(grep-verified; no `TcpStream`/HTTP client).

**Identifier analysis.** Rows carry a rotating 128-bit `receipt_pid` —
never a device id, serial, hostname, MAC, pool, or wallet. The
device_id→pid map is controller-local, in-memory only, never serialized
into any export. Payload content is swept at BOTH produce and collect time
against a NEVER-IN list (pool/wallet/stratum/hostname/serial/mac families)
on top of strict `deny_unknown_fields` parsing (unknown field = refusal).

**Countermeasures and enforcement points.**
- Replay defense: per-(pid, class) monotonic seq; exact-duplicate re-pull is
  idempotent, same-seq-different-bytes is refused and counted (test-pinned).
- Spoof defense: rows verify under the device's ENROLLED identity key — an
  announce can never self-certify (test-pinned).
- Receipts-never-authority: rollups compute promotion-ELIGIBILITY only; no
  code path from receipt evidence to any rung flip or feed mutation
  (negative test pins the method surface; C10-F2).
- Export: single path, explicit human action, controller-key-signed pack
  with a fixed honesty attestation sentence ("witnessed never means
  certified; no efficiency percentage is claimed").
- Cross-grammar drift: controller/sim envelope grammars pinned
  byte-identical by a golden parity test.

**Residual risk + honest label.** T3 evidence is SELF-REPORTED by
participating testers; the label "T3 telemetry-witnessed (self-reported)"
is mandatory at every render surface, with threshold deltas adjacent
(C10-F4). The image-level §3 deny-all-egress boot capture on a
telemetry-enabled image is BOUND TO THE NEXT TRAIN FREEZE (drop2-freeze
checklist §5.4) — trains are operator-gated, so no image carrying this code
can publish without that re-run. In-tree, the falsification surface is the
egress-guard test (controller phones nothing but the fleet with telemetry
fully ON) plus the module no-socket grep.

**Statement impact.** `NO_TELEMETRY_STATEMENT.md` bumped 1.0-draft →
1.1-draft (strengthen-only; §1/§2.1/§2.5 rewritten to shipped mechanisms).

## 2026-10-09 — W9-D G4 fix: mining_health size bound made real (payload-scoped)

**Change.** `telemetry_receipts.rs` record: the per-tier mining_health
bounds (512/2048/8192 bytes) now measure the serialized CLASS PAYLOAD
instead of the whole envelope (telemetry_receipts.rs:482-502; schema §2.3
updated to match).

**Why this is strengthen-only in effect.** As landed, the envelope-scoped
tier-0 bound was unsatisfiable — the envelope's fixed public legs (two
64-hex image hashes, the 32-hex rotating pid, the 128-hex Ed25519
signature, key names) sum to ~580 bytes before any payload, so EVERY
tier-0 mining_health row was refused at the size gate and silently dropped
by the sampler: the documented tier-0 dial did not exist in practice. The
fix imposes the documented numbers as real payload content caps. Refusal
behavior is unchanged in kind — oversize is refused fail-closed, never
truncated. No field was added, no band widened, no NEVER-IN identifier
touched; the tier-1/tier-2 bounds tighten in effect (they now bind real
content). Verified by the module suite (16/16, twice consecutively).

**Statement impact.** None — `NO_TELEMETRY_STATEMENT.md` 1.1-draft
describes the banded tiers, which now function as documented.

## 2026-10-09 — W9-D3 config write path: consent-section admission (strengthen-only)

**Change.** The daemon's config law now admits a `[telemetry.qualification]`
section through POST /api/config and settings import (previously the key
was refused by CONFIG_ALLOWED_KEYS / CONFIG_IMPORT_ALLOWED_SECTIONS, and a
persisted section would have parked the daemon at start for want of a
typed home in DcentraldConfig).

**Privacy posture.** Strengthen-only, no new data: admission is validated
by the consent ENGINE's own strict parser (one shape law — never looser
than the engine); sections REPLACE rather than deep-merge (a stale
`transmit.enabled=true` cannot survive a disable write); absent section =
no statement (defaults OFF, no error, prior consent cleared — never
latched); unknown keys/classes/tiers refuse the whole subsystem exactly
as before. No new route, socket, egress, or authority; consent remains a
local act through the existing POST surface. Defaults stay OFF in three
pinned ways (serde defaults, management-only default test, no-statement
semantics). Older images keep their refusal surface verbatim (back-compat
honesty pinned by test).

**Statement impact.** None — `NO_TELEMETRY_STATEMENT.md` describes the
consent shape and its defaults; this change admits that exact documented
shape through the local config write path (schema §4, playbook §6, and
tester-guide §2 now document the working opt-in path).
