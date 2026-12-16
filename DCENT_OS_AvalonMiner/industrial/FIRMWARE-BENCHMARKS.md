# Comparing Avalon firmware on hardware

Run stock firmware and the DCENT_OS candidate on the same unit, one pair per
work mode. Keep the power supply, AC input, room temperature, airflow, sound
meter position, pool endpoint, difficulty settings and test-window duration
matched. Give each run the same warm-up period before recording the window.
Use a fresh worker for each run and retain the original pool and meter records
with the firmware digest. Repeat in both orders when temperature drift or
changing pool conditions could affect the outcome.

## Record the comparison

`scripts/compare_firmware_benchmarks.py` takes two normalized JSON records and
prints the measurements, firmware and input digests, and candidate-minus-stock
deltas. It rejects changes to the unit, board, model, mode, test profile or
window length. Use `test_profile` as an identifier for the written test setup,
including instrument and uncertainty details. The tool compares existing local
records. It cannot establish how the measurements were taken.

```sh
python3 scripts/compare_firmware_benchmarks.py stock.json candidate.json
```

Each input uses this shape. The values here are illustrative.

```json
{
  "schema": "dcent.avalon.firmware-benchmark.v1",
  "conditions": {
    "model": "Avalon Nano 3S",
    "board": "N_MM1v1_X1",
    "unit": "bench-unit-01",
    "mode": "normal",
    "test_profile": "bench-1-2026-11"
  },
  "firmware_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "duration_s": 3600,
  "measurements": {
    "wall_energy_wh": 140,
    "accepted_difficulty": 5000000,
    "rejected_difficulty": 100000,
    "stale_difficulty": 0,
    "reported_ths": 6.1,
    "peak_chip_temp_c": 84,
    "noise_laeq_dba": 38,
    "hardware_errors": 0,
    "restarts": 0,
    "unavailable_s": 0,
    "install_s": null,
    "first_accepted_share_s": 42,
    "restore_s": null
  }
}
```

- `wall_energy_wh` is the energy consumed over the entire window as measured
  at the AC outlet. `accepted_difficulty`, `rejected_difficulty` and
  `stale_difficulty` are pool-side difficulty totals for mutually exclusive
  share outcomes over that same window. All four measurements are required.
- Optional measurements may be omitted or recorded as `null`. Record miner
  hashrate as the window mean and chip temperature as the highest valid sensor
  reading. Exclude vendor sentinel values before recording the temperature.
  Measure A-weighted equivalent noise (`LAeq`) over the same window and distance.
- Count hardware errors and restarts during the window. Record service outage
  seconds against the same observation rule for both firmwares. Use identical
  start and stop definitions for installation, time to first accepted share
  after a cold start, and restoration to functioning stock firmware. These
  three timing measurements can come from separately authorized test windows.

The accepted hashrate estimate uses pool difficulty × 2³² ÷ elapsed seconds,
converted to TH/s. Its variance depends on share count and difficulty. Wall
J/TH divides the mean real AC power by the accepted hashrate estimate. Reject
and stale percentages use total submitted difficulty. J/TH is unavailable when
no shares were accepted. Compare sustained measurements and instrument error
before drawing conclusions from the reported deltas.

## Release evidence

Qualify the exact board and firmware combination with cold boot, complete
chain enumeration, pool-accepted shares, long-run availability, and a verified
factory restore. Test faults and recovery separately. Record cooling and
thermal behavior, sensor and fan failures, loss of pool, restart recovery,
power loss during update, and restoration time on a fixture authorized for
those actions. A change in hashrate or J/TH does not establish safe thermal
behavior, install compatibility, or recovery.

| Model | Canaan published rating | Firmware comparison status |
|---|---|---|
| Avalon Nano 3 | 2.5–4 TH/s, up to 140 W | Real-stock coexistence evidence. No matched DCENT mining run. [Canaan Nano 3](https://www.canaan.io/nano/) |
| Avalon Nano 3S | 6 TH/s, 140 W adapter | Separate Nano 3S SDK path. No matched DCENT SDK mining run. [Canaan Nano 3S](https://www.canaan.io/nano3s/) |
| Avalon Q | 90 TH/s, 1,674 W, 18.6 J/TH | Exact-board firmware qualification and paired run pending. [Canaan Avalon Q](https://www.canaan.io/minerq/) |
| Avalon Mini 3 | Up to 37.5 TH/s | Model-specific qualification and paired run pending. [Canaan Avalon Mini 3](https://www.canaan.io/mini3/) |
