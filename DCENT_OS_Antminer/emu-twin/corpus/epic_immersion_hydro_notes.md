# ePIC immersion/hydro topology notes (corroborating oracle)

## PROVENANCE HEADER

| field | value |
|---|---|
| source corpus |  (sha256 `cb3c84f25639b5737155042f4b36f2d408e333e9913dd4f6a2fcdcc493ee617e`), per-model DB records, decoded 2026-08-25 into `DCENT_OS_Antminer/dcentrald/dcentrald-silicon-profiles/src/hashboard_topology_v1_24_0_delta.json` |
| label | [EPIC-caveated] — corroborating ORACLE data only |
| oracle-class | YES — never a shipped default (plan §11 C2-F2); never outranks Bitmain stock `topol.conf` where both exist; conflicts are RECORDED, stock is never overwritten |
| extracted by | E6 (DCENT_Thermal + DCENT_RE), board evidence review, 2026-10-07; desk-only read of the already-decoded delta JSON (no new ePIC binary pass) |
| cross-check baseline | [STOCK-BITMAIN] trees `s21-xp-hydro-20241011`, `s21-hydro-20240519` (this directory, `stock_immersion_hydro_policy.json`) |

## THE SIX ePIC CAVEATS (binding, root 2026-08-01 — apply to every row below)

1. ePIC ships **their own Xilinx bitstream** — every PL/AXI address in their DT is in
   **their** fabric; our `a lab unit`-live rules must not be edited on ePIC evidence.
2. Their **absence** of a workaround is not a refutation of our live findings.
3. Their hashboard DB is **Bitmain-derived but ePIC-transcribed** (real typos exist) and
   does not outrank our measurements or Bitmain stock.
4. The 48-`model_id` roster is **v1.22.0-only** (v1.24.0 delta adds 11 SKUs incl. these).
5. Their Xilinx build is a **feature flag on the BeagleBone build**, not independent
   Zynq evidence.
6. Naive `strings` diffing of `bms-miner` produces false findings — these rows come from
   the length-prefixed DB decode, not strings.

Plus the standing `gpio437` PSU-polarity item: board_target-scoped, not one Amlogic pin.

## Row 1 — M1HB70602 (immersion SKU, BM1370)

- chain: 3 chains/unit, 91 chips/chain, 13 rows x 7 cols, 13 domains x 7 chips
- `vendor_declared_pic`: **PIC1704 @ i2c 0x20** (present — same as stock hydro)
- board_sensors: **4x LM75A quadrants** (0x48 right-top, 0x49 right-bottom, 0x4A left-top,
  0x4B left-bottom) — i.e. the immersion board keeps the air-SKU LM75 quadrant layout
- switch_sensors: 4x LM75A @ 0x4C with anchor ASICs (0/6/48/76), two flagged
  `power_by_ctrlboard`
- eeprom AT24C02D @ 0x50; `vendor_declared_addr_interval` = 2 (stock hydro BM1370 interval = 1
  in s21-xp-hydro topol — recorded discrepancy, ePIC-transcription suspected, NOT a stock edit)

**Corroboration vs stock:** stock has no immersion firmware image readable (s21-imm AML
encrypted), so ePIC M1HB70602 is the **only held vendor record of an immersion hashboard
topology**. Its shape (LM75 quadrants + PIC1704 + no extra coolant sensors) corroborates
our shipped immersion design assumption: immersion changes the *cooling policy*, not the
sensor set — fail-closed temperature custody still has 4 LM75 quadrants to watch.

## Row 2 — H6HB70801 (hydro SKU, BM1370)

- chain: 3 chains/unit, 85 chips/chain, 10 rows x 9 cols, 17 domains x 5 chips
- `vendor_declared_pic`: **null** (no PIC1704 declared)
- board_sensors: **empty** (no LM75 quadrants)
- switch_sensors: 7x **TMP451** @ i2c 0x4C channels 0-6 (one anchored to ASIC 0) +
  2x LM75A (0x4C ch5, 0x48 ch6)
- eeprom AT24C02D @ 0x50

**CONFLICT vs Bitmain stock (recorded, never overwrite):** every stock hydro topol we
hold (HHB566xx, HHB686xx, H6HB706xx — BM1366/BM1368/BM1370) declares **PIC1704 + 4x LM75A
quadrant sensors under the chain PIC**, and no TMP451 anywhere. ePIC's H6HB70801 declares
TMP451 channels and no PIC. Adjudication: (a) H6HB70801 is a **newer/different board**
(708-range vs stock's 706-range; the 20260915 acquisition confirms Bitmain's own S21+
Hyd. is H6HB70701) — plausibly a real Bitmain board-generation change ePIC supported
first; (b) or it is an ePIC transcription artifact (caveat 3). Either way stock facts
stand; the TMP451-vs-LM75 delta is flagged for the first live S21+-Hydro teardown.

**Corroboration that survives the conflict:** hydro replaces quadrant air sensors with
coolant-loop-referenced channels in BOTH vendors' newer records (stock 2024 bmminer
strings: `inlet_board_temp/outlet_board_temp/inlet_water_temp/outlet_water_temp` +
`difference between inlet and outlet is too large` guard; ePIC: channelized TMP451).
Direction: DCENT hydro support must treat inlet/outlet differential as a first-class
safety input, exactly as stock does.

## Policy-surface note

ePIC v1.24.0 `/etc` carries no immersion/hydro cooling-mode config (checked: zero
`immersion|hydro` hits in `fs-amlogic/etc/`) — their cooling policy is compiled in
`bms-miner`/web UI, out of this wave's config-layer scope. No ePIC thermal constants
are cited at all; this file records topology/sensor structure only.
