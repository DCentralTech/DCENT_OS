# DCENT_OS Grafana Dashboards (G6)

Ready-to-import Grafana dashboards that consume the **native dcentrald
Prometheus exporter** (`GET /metrics`, G5). No exporter sidecar, no
PushGateway — dcentrald serves canonical Prometheus text exposition
(`text/plain; version=0.0.4`) directly, the same way BraiinsOS ships its
exporter.

This is **artifact only** — JSON + scrape config. Nothing here runs on a
miner or touches the mining/voltage/NAND path.

## Files

| File | What |
|---|---|
| `dcentos-overview.json` | Fleet/single-miner overview: hashrate, power, efficiency, HW-error rate, share rate, temps, fans, BTU/h, uptime. `$instance` is multi-select for fleet view. |
| `dcentos-per-chip-thermal.json` | Per-board (per-chain) deep dive: per-chain temp (graph + bar gauge), responding-chip-count health proxy, per-chain hashrate / HW-error rate / frequency / chip-rail voltage. `$instance` single-select. |
| `dcentos-fleet.json` | **Fleet-controller operations** (Phase B): known/enrolled devices, fleet hashrate + wall power, per-device hashrate/temp/watts, devices-up by `board_target`, staged-rollout ring state timeline (0=pending 1=running 2=green 3=HALTED), halted-rings stat, egress-refused must-stay-0 panel. `$fleet` multi-select from the scrape-job `fleet` label. |
| `provisioning/datasource.yml` | Example Grafana provisioned Prometheus data source. |
| `provisioning/dashboards.yml` | Example Grafana dashboard provider pointing at this directory. |
| `provisioning/alerting/fleet.yml` | Grafana unified-alerting rule provisioning (apiVersion 1): hashrate-drop (>20% vs 1h baseline), watt-anomaly (>20% above 1h baseline), temp-threshold (>80 °C), device-offline (`dcent_fleet_device_up == 0`), rollout-halted (phase 3). Semantics mirror the dcent-fleet-controller AlertEngine + halt criteria — the same policy in two enforced places. |
| `provisioning/alerting/fleet-notifications.yml` | Contact point (`dcent-fleet-webhook`, plain-HTTP `http://host:port/path` with explicit port — the controller `WebhookSink` convention) + notification policy routing the `DCENT_OS` folder to it. |

## 1. Scrape config (Prometheus)

dcentrald serves `/metrics` on the dashboard/REST port (default `8080`).
Add a job to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: dcentos
    metrics_path: /metrics
    scrape_interval: 15s
    static_configs:
      - targets:
          - 192.0.2.10:8080   # miner-a
          - 192.0.2.11:8080   # miner-b
          - 192.0.2.12:8080   # miner-c
        labels:
          fleet: example
```

Or, for a larger fleet, use file-based service discovery:

```yaml
scrape_configs:
  - job_name: dcentos
    metrics_path: /metrics
    scrape_interval: 15s
    file_sd_configs:
      - files: ['/etc/prometheus/dcentos_targets.json']
```

```json
[
  { "targets": ["192.0.2.10:8080", "192.0.2.11:8080"], "labels": { "fleet": "example" } }
]
```

> **Auth note.** If `metrics_require_auth = true` in dcentrald config
> (the shipped default), `/metrics` requires the API session/bearer like
> the rest of `/api/`. For a closed home LAN, set
> `metrics_require_auth = false` (via `/api/config` / `dcentrald.toml`)
> so Prometheus can scrape unauthenticated, or run Prometheus behind the
> same trust boundary. dcentrald never logs scrape credentials.

## 2. Import the dashboards

### Manual (UI)

Grafana → Dashboards → New → Import → Upload JSON file → pick the
Prometheus data source when prompted (`DS_PROMETHEUS`).

### Provisioned (recommended for a kiosk / always-on Grafana)

Copy this directory onto the Grafana host and point Grafana's
provisioning at it:

```
/etc/grafana/provisioning/datasources/dcentos.yml   <- provisioning/datasource.yml
/etc/grafana/provisioning/dashboards/dcentos.yml    <- provisioning/dashboards.yml
/var/lib/grafana/dashboards/dcentos/                <- *.json
```

Restart Grafana; both dashboards appear under the **DCENT_OS** folder and
auto-update when the JSON changes.

### 2b. Provision the fleet dashboard + alert rules (controller host)

The fleet-controller (Phase B) serves its own `/metrics` on loopback (bind a
LAN port or run Prometheus on the same host). Add a second scrape job —
the `fleet` label is the per-fleet grouping key used by `dcentos-fleet.json`
and the alert rules:

```yaml
scrape_configs:
  - job_name: dcentos-fleet-controller
    metrics_path: /metrics
    scrape_interval: 15s
    static_configs:
      - targets:
          - 192.0.2.5:8085   # dcent-fleet-controller host
        labels:
          fleet: main
```

Provisioning layout:

```
/etc/grafana/provisioning/alerting/fleet.yml                 <- provisioning/alerting/fleet.yml
/etc/grafana/provisioning/alerting/fleet-notifications.yml   <- provisioning/alerting/fleet-notifications.yml
/var/lib/grafana/dashboards/dcentos/dcentos-fleet.json       <- dcentos-fleet.json
```

Edit the `dcent-fleet-webhook` contact-point URL in
`fleet-notifications.yml` to your operator alert sink — it must stay
`http://host:port/path` with an explicit port (the controller `WebhookSink`
convention; the controller itself serves no inbound webhook — its HTTP
surface is read-only by law).

> **Honest-empty note.** The controller publishes
> `dcent_fleet_rollout_state` series only while a rollout campaign is
> tracked. No series = no active rollout: the ring panels show "No data"
> and no rollout alert fires. That is the honest state, not a breakage.

## 3. Metric reference

All series are emitted by `dcentrald_api_types::prometheus_metrics`
(unit-tested, host-safe). Metric names are stable — do not rename without
updating both dashboards.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `dcentrald_info` | gauge (=1) | `version`,`model`,`mode`,`firmware` | Build/identity |
| `dcentrald_hashrate_ghs` | gauge | — | Instantaneous GH/s |
| `dcentrald_hashrate_5s_ghs` | gauge | — | 5s rolling GH/s |
| `dcentrald_hashrate_15m_ghs` | gauge | — | 15m avg (only if available) |
| `dcentrald_hashrate_24h_ghs` | gauge | — | 24h avg (only if available) |
| `dcentrald_power_watts` | gauge | — | Board watts |
| `dcentrald_wall_watts` | gauge | — | Wall watts |
| `dcentrald_efficiency_jth` | gauge | — | J/TH |
| `dcentrald_btu_h` | gauge | — | Heat output BTU/h |
| `dcentrald_temp_c` | gauge | `chain` | Per-board temp °C |
| `dcentrald_chain_hashrate_ghs` | gauge | `chain` | Per-board GH/s |
| `dcentrald_chain_chips` | gauge | `chain` | Responding chips (chip-health proxy) |
| `dcentrald_chain_frequency_mhz` | gauge | `chain` | Per-board MHz |
| `dcentrald_chain_voltage_mv` | gauge | `chain` | Per-board chip-rail mV |
| `dcentrald_chain_errors_total` | counter | `chain` | Cumulative CRC/HW errors |
| `dcentrald_hw_errors_total` | counter | — | Sum of all chain errors |
| `dcentrald_hw_error_rate` | gauge | — | errors / (accepted+rejected+errors) |
| `dcentrald_fan_rpm` | gauge | `fan` | Per-fan RPM |
| `dcentrald_fan_pwm` | gauge | `fan` | Per-fan PWM % (home cap 30) |
| `dcentrald_shares_accepted_total` | counter | — | Accepted shares |
| `dcentrald_shares_rejected_total` | counter | — | Rejected shares |
| `dcentrald_pool_connected` | gauge | — | 1=connected |
| `dcentrald_pool_connecting` | gauge | — | 1=connecting (≠ connected) |
| `dcentrald_pool_difficulty` | gauge | — | Current pool target difficulty |
| `dcentrald_uptime_seconds` | counter | — | Daemon uptime |

> **Truth contract.** `dcentrald_pool_connecting` is a *distinct* series
> from `dcentrald_pool_connected` (connecting ≠ connected, per the Wave
> 9E pool-state contract). `dcentrald_pool_difficulty` is the pool
> *target* difficulty, not achieved/lucky-share difficulty. 15m/24h
> hashrate series are emitted **only when the daemon actually has that
> rolling window** — they are never fabricated, so a panel may legitimately
> show "No data" for them on a fresh boot.

### 3b. Fleet-controller metrics (`dcent_fleet_*`)

Emitted by `dcent-fleet-controller` `src/httpd.rs` (`FleetMetrics::render` +
per-device gauges). Metric names are stable — do not rename without updating
`dcentos-fleet.json` and `provisioning/alerting/fleet.yml`.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `dcent_fleet_device_up` | gauge | `device_id`,`board_target` | 1 = status collected |
| `dcent_fleet_hashrate_ths` | gauge | `device_id` | DeviceStatus hashrate TH/s |
| `dcent_fleet_watts` | gauge | `device_id` | DeviceStatus wall watts |
| `dcent_fleet_max_temp_c` | gauge | `device_id` | max of temps_c |
| `dcent_fleet_push_total` | counter | `board_target`,`result` | Signed-config pushes (`accepted`/`refused`) |
| `dcent_fleet_rollout_state` | gauge | `campaign`,`ring` | 0=pending 1=running 2=green 3=halted |
| `dcent_fleet_enrolled_devices` | gauge | — | Devices holding enrollment certs |
| `dcent_fleet_known_devices` | gauge | — | Inventory size |
| `dcent_fleet_egress_refused_total` | counter | — | EgressGuard refusals (must stay 0) |

> **Truth contract.** `dcent_fleet_device_up == 0` means "no collected
> status snapshot", not "device answered dead" — dark devices drop the
> connection at transport level. Share counters do not exist in this
> family at all (DeviceStatus v1 carries no share telemetry) — the fleet
> dashboards never fabricate them.

## 4. Relationship to the CSV ring

dcentrald also writes a LuxOS-style 3-tier CSV history to
`/data/metrics/{5s,1m,5m}.csv` (`metrics_export` task). That is a
**separate, additive** surface (local file history / offline analysis) —
the Prometheus exporter here is for live scrape/alerting. Neither
replaces the other; both read the same daemon watch-channel state.

[Support D-Central's open-source mining work](https://d-central.tech/fund/)
