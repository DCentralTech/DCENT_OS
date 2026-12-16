# DCENT_OS No-Telemetry Attestation — PUBLIC STATEMENT (DRAFT)

> **STATUS: DRAFT for operator sign-off.** Statement text for the release
> pages, repo README, and firmware About screen; technical backing in §2.
> v1.1 (2026-10-08): the opt-in qualification-receipts program designed in
> wave 1 is now IMPLEMENTED in-tree (wave 8, R6 design) and this
> statement was strengthened — not weakened — to describe the shipped
> mechanisms exactly (§1, §2.1, §2.5). Review entry: `PRIVACY_REVIEW_LOG.md`
> #1.


> **Transitional signing key (binding notice).** Current release signatures use the TRANSITIONAL development beta key (published fingerprint — see `KEY_CEREMONY_TEMPLATE.md`); the production multi-custodian ceremony runbook is public. This notice rotates off in one publish when the ceremony completes.

**Fund / support DCENT_:** https://d-central.tech/fund/

## 1. The statement (public text)

> **DCENT_OS does not phone home.**
>
> A default DCENT_OS image makes **zero unsolicited outbound connections**.
> There is no telemetry, no analytics, no crash reporting, no "usage
> statistics", no remote kill switch, and no vendor backdoor. Your miner's
> configuration, hashrate, pool list, and existence are **your data** — the
> firmware does not export them anywhere you did not explicitly point it at
> (your pool, your dashboard, your network).
>
> What DCENT_OS does instead: the *release channel* is signed and
> verifiable, so you can prove what you installed — without the firmware
> ever reporting it back to us. Trust moves to artifacts you can check, not
> data we collect.
>
> **Optional, explicit, local — and now concrete:** DCENT_OS ships an
> opt-in **qualification receipts** program (default off everywhere). It is
> (a) default-off — two separate consent flags, both off, both local-only
> settings a signed fleet push can never touch; (b) enabled only by an
> explicit operator action on the device; (c) generated as **local, signed
> files you can read** before anything leaves the machine; (d) documented
> field-by-field in a public schema (`dcent.telemetry.receipts/v1`); and
> (e) **pulled, never pushed** — even with telemetry fully on, your miner
> never opens a connection to send receipts; it only answers read-only
> requests on your LAN, and forwarding anything onward is a human act with
> a signed, readable evidence pack. There is no gray zone.

## 2. Technical backing (engineering claims behind the statement)

Each claim maps to a checkable mechanism, not a promise:

1. **Default-off by construction.** There is still no telemetry agent,
   process, or scheduler in the default image — nothing that could "phone".
   Since v1.1, qualification-**receipt emission code is compiled into the
   daemon but inert by construction**: the local receipt sampler is a no-op
   until the operator turns `collect_consent` on (a local setting; the key
   is in the fleet signed-push denylist, so no remote push can ever set
   it), and the read-only receipts route stays **404-unexposed** until
   then and **403-gated** until the separate `transmit_consent` is also
   on. The receipt module contains **no outbound socket of any kind**
   (grep-verifiable: no `TcpStream`, no HTTP client — enforced by review
   and pinned by module-level tests). Signed images still pin the exact
   daemon bytes (`*.runtime-image.json` carries `daemon_sha256`), so the
   claim is attached to a hash you can audit (`strings`/egress review on
   the pinned binary).
2. **Signed images beat self-reporting.** Because every image and its
   manifest are Ed25519-signed and commit-pinned, customers establish what
   the firmware *is* from artifacts (verify tool) — D-Central learns nothing
   about who flashed what. No "activation" server exists.
3. **Egress inventory, verifiable.** Default network behavior: DHCP, DNS as
   configured, Stratum to operator-configulated pools, mDNS/HTTP on the LAN
   (dashboard). The audit-prep bundle includes a deny-log capture of a
   default boot (§3.8 of `AUDIT_PREP_CHECKLIST.md`) so a third party can
   falsify this claim — falsifiability is the point.
4. **Control plane posture.** Release images fail closed on unauthenticated
   control (MCP write path requires a provisioned bearer token; read stays
   LAN-local). No vendor-relayed remote management exists at any tier.
5. **Opt-in receipts — shipped mechanisms** (v1.1; implemented wave 8 per
   the R6 design; every constraint from 1.0 is preserved and now
   machine-checked):
   - **two-step, local-only consent:** `collect_consent` (emits local
     signed files) then `transmit_consent` (exposes the read-only route);
     both default OFF; both keys live in the fleet signed-push SAFETY
     DENYLIST (exact + family rules) so no fleet-wide telemetry is one
     push away — triple-enforced controller- and device-side;
   - receipts are emitted as **local, signed files first** (spool under
     the daemon's data dir, Ed25519-signed per row under the device's
     enrolled identity key, replay-defended by monotonic sequence);
     transmission is the second opt-in and is **controller-PULL only**:
     the collector GETs the read-only route through the egress guard
     (operator-subnet/loopback purposes only);
   - public field-by-field schema, namespace `dcent.telemetry.receipts/v1`
     (rows), `dcent.telemetry.pull/v1` (pull envelope),
     `dcent.telemetry.evidence-pack/v1` (signed export); strict
     `deny_unknown_fields` parsing on BOTH ends — an unknown field is a
     refusal, never a pass-through;
   - **no stable identifier leaves the device:** exported rows are keyed
     by a rotating 128-bit `receipt_pid`; the device-id→pid map stays
     controller-local and is never exportable; payloads are swept against
     a NEVER-IN list (pool/wallet/stratum/hostname/serial/MAC families)
     at both produce and collect time;
   - **forwarding is a human act:** the only export path produces a
     controller-key-**signed evidence pack** by explicit operator action
     — no DCENT_OS component sends it anywhere; receipts compute
     promotion-*eligibility* only and can never flip a quality rung
     (receipts-never-authority, pinned by negative test);
   - the attestation above is updated the day any of this changes — the
     statement is versioned with the release it ships in.

## 3. How to check us (public instructions)

```bash
# 1. Verify your image is the attested one (signed manifest + daemon hash):
py -3 verify_release.py --root <downloaded-tree> --manifest MANIFEST_DROP1_*.json \
    --pubkey release-beta.pub.pem --feed beta.json

# 2. Watch what it does (any firewall/router, or an audit lab):
#    deny-all egress -> boot -> the only expected flows are DHCP/DNS + the
#    pools you configured. Anything else: file an issue, we treat it as
#    release-blocking.
```

## 4. Versioning

| Statement version | Ships in | Change |
|---|---|---|
| 1.0-draft | Drop 1 (beta) | Initial text; opt-in receipts constrained to §2.5 |
| 1.1-draft | next release (Drop 2, pending) | Opt-in qualification receipts IMPLEMENTED in-tree (wave 8 / R6): §1 and §2.5 rewritten from design constraints to shipped, machine-checked mechanisms; §2.1 restated for compiled-in-but-inert emission code (still zero unsolicited outbound connections, still no agent/process; consent keys denylisted against signed push). Strengthen-only; nothing a 1.0 reader was told is weakened. Review: `PRIVACY_REVIEW_LOG.md` #1; image-level §3 deny-all-egress re-run bound to the next train freeze (checklist §5.4). |

This attestation may only be strengthened, never silently weakened, within a
statement version; any weakening (e.g. adding mandatory update checks) ships
as a new version called out in the release notes and the About screen.

---

*DCENT_ open-source trust program — D-Central Technologies.
Fund / support: **https://d-central.tech/fund/** *
