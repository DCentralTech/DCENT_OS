# dcent-fleet-sim

Simulated DCENT_OS miners for developing and testing `dcent-fleet-controller`
with **zero live hardware** (campaign 2026-10-05 DCENT_OS superiority program,
wave1/a4 architecture, wave4 D5 + wave6d E4 Phase B + the 2026-10-11 P1/A8
fold).

**Status: Phase B + A8 landed.** Real device fleet behavior lives in `dcentrald`
(mDNS announcer, `/metrics`, signed channel feed); this crate fakes the
device surface the controller needs, on loopback, so every controller
feature is e2e-tested against simulation: discovery announce, signed
config push, the mTLS pairing/enrollment window, staged upgrades, T3
qualification receipts (consent-gated), and the A8 curtailment ladder.

## What each simulated device serves

- `GET /api/status` — `dcentos.fleet-status/v1` JSON: `device_id`, `model`,
  `board_target`, `hostname`, `ip`, `api_port`, `hashrate_ths`, `watts`,
  `temps_c`, `version`, `config_fingerprint`, `pool_url`, `curtailment`
  (`active`|`entering_sleep`|`sleeping`|`waking`; absent on pre-A8
  devices = `active`). Hashrate/watts are rendered by the A8 curtailment
  ladder (see below), not static fields.
- `GET /metrics` — Prometheus text (hashrate / watts / max temp gauges).
- `POST /api/config/apply` — accepts a `dcentos.signed-config-push/v1`
  envelope and **validates everything it accepts**:
  1. size bound (64 KiB), strict JSON parse (unknown/duplicate fields rejected);
  2. profile string must be exactly `dcentos.signed-config-push/v1`;
  3. Ed25519 signature over the exact payload bytes, verified against the
     operator public key pinned at device construction (the v0 stand-in for
     the mTLS enrollment ceremony);
  4. C2-F1 **device-side safety denylist** — correctly-signed configs that
     touch forbidden safety fields are rejected with `403` and a loud
     `SAFETY DENYLIST (C2-F1)` error naming every offending field;
  5. v0 flat-config contract — values must be scalars (a denylisted key
     cannot hide inside a nested object);
  6. board-target addressing check.

  Error mapping: malformed → `400`, bad/missing/wrong-key signature → `401`,
  forbidden safety field → `403`, not addressed → `409`.

- mDNS-style announce: a compact JSON datagram (`dcentos.fleet-announce/v1`,
  identity fields mirroring `dcentos_discovery.rs`) unicast to the
  controller's UDP intake. Real 224.0.0.251:5353 multicast is a future
  feature-gated controller module — deliberately not fought on Windows host
  networking; the packet schema is the durable contract.

## No-cloud / no-telemetry posture

The simulator opens exactly two kinds of sockets: listening TCP on
`127.0.0.1` and one outbound UDP socket to the controller intake. It makes
no other outbound connection and phones nothing (machine-checked by the
`outbound_tcp_dials` counter, which the fleet suite and the P1 demo
assert stays 0). C2-F3 (telemetry governance): qualification receipts ARE
implemented (wave 8/9) as the consent-gated controller-PULL program —
collect-consent and transmit-consent are separate local flags, both
default off, both on the SAFETY_DENYLIST (never remotely settable), and
the receipts route only answers inbound GETs. There is no device-initiated
egress path at all in this crate.

## A8 curtailment ladder (fleet drill surface)

`src/curtailment.rs` models the LuxOS-bar cut ladder so the fleet drill
can MEASURE latencies honestly on loopback:

- **Cut (sleep):** hash power drops to 0 the instant the signed
  `fleet_curtail="sleep"` command is accepted (the workspace safety law:
  cut hash before anything else), then board power ramps to the ~25 W
  sleep floor within a 5 s budget. Watchdog/API/stratum stay up.
- **Restore (wake):** one monotonic ramp back to the device's active
  baseline over 60 s.
- **Reboot-persistent intent:** the sleep command persists to
  `<state_dir>/<device_id>.curtail.json` and re-applies at boot — a
  curtailed device that reboots comes up STILL curtailed (a corrupt
  intent file is a hard boot error, fail-closed).
- `fleet_curtail` rides the ordinary signed-push path and is
  deliberately NOT denylisted: cutting hash power is the SAFE direction
  (the denylist exists to stop fleet-wide *upward* actuation).

## Defense in depth (C2-F1)

`src/denylist.rs` carries the device-side denylist as an exhaustively
enumerated `const` (92 exact fields + 34 family substrings — grown from
the 67+28 wave-5 D5-F1 fold; the daemon's REAL safety-bearing config
fields:
DVFS, thermal setpoints, HackerMode raw access, diagnostic skips, fan
floors/sequencing, watchdog/rollback fail-safes, power ceilings,
override acknowledgements, polarity), declared independently from the
controller's copy so a bypass of one wall does not bypass the other.
Both copies are pinned verbatim by tests in their own crates AND by a
cross-crate byte-identity test in the controller (C3 D5-F2); any edit to
either is a review-visible safety decision. The exhaustive sweep test
(`device_rejects_signed_but_forbidden_config_for_every_denylist_entry`)
pushes every single denylisted field over the wire with a VALID signature
and requires `403` for each.

## Scope notes

- Threads + `std::net` only, no async runtime (host tool, not firmware;
  mission-scoped).
- Staged upgrades ARE simulated (Phase B): check/fetch/apply endpoints
  with the daemon's refusal semantics, hardware-recipe gating, and the
  controller's pinned-sha witness loop.
- Host-side dev tool ONLY: this crate is never compiled into OS images
  (members-only workspace, not in `default-members`).

[Fund DCENT development](https://d-central.tech/fund/)
