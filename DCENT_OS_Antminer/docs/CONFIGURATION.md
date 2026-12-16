# Configuration

DCENT_OS is configured through a single TOML file. On a running miner it lives at
**`/data/dcentrald.toml`** (a read-only baked default ships in the image; the `/data` copy
overrides it and survives reboots and A/B upgrades). Edit it via the dashboard, the REST API, or
directly over SSH, then restart the daemon (`/etc/init.d/S82dcentrald restart`).

## Key sections

```toml
[mining]
enabled        = true    # waits for an owner pool and worker
frequency_mhz  = 525     # per-platform; the autotuner adjusts within safe bounds

[[pool]]                 # your pool (you keep 100% of this hashtime)
url      = "stratum+tcp://your.pool:3333"
worker   = "your-btc-address-or-account"
password = "x"
# Sub-1.0 share difficulties: default false = the daemon clamps any pool
# difficulty below 1.0 to the difficulty-1 target (conservative floor,
# byte-identical to historical behavior). Set true only if your pool genuinely
# sends fractional difficulties (solo/lottery pools to low-hashrate miners)
# AND your platform's nonce source can report sub-difficulty-1 shares — then
# shares are gated at the true fractional target floor(pdiff_1 / difficulty).
# Decision record: 
# honor_fractional_difficulty = false

[donation]               # 0% default — opt-in, transparent, fully disableable
enabled       = false    # DCENT_OS ships with ZERO mandatory fee
percent       = 0.0      # opt in at 1.0–5.0; set 0 or enabled=false to turn it off
pool_url      = "stratum+tcp://pool.d-central.tech:3333"   # DCENT_Pool (Solo/Guild)
worker        = "DungeonMaster"
fallback_pool_url = "stratum+tcp://stratum.braiins.com:3333"  # used only if the primary is down
fallback_worker   = "DungeonMaster"
cycle_duration_s  = 3600 # at an opted-in 2%, that's ~72s of donation per hour

[thermal]
fan_max_pwm = 30         # home/quiet cap; the daemon cuts hash before exceeding this

[power.psu_override]      # supported PSU-bypass lane; no smart-PSU/Loki when the platform matrix allows it
enabled  = false
model    = "APW3"
voltage_v = 12.8
```

## Donation

DCENT_OS ships with the donation **off — 0% by default, no mandatory fee, ever**. The donation is
a voluntary, opt-in, transparent slice of hashtime — never a hidden dev fee. It routes to
**DCENT_Pool**, D-Central's [Solo/Guild pool](FAQ.md#what-is-dcent_pool), and shows a live
"DONATING" indicator on the dashboard whenever it's active. Set `percent = 0` or `enabled = false`
to disable it entirely. If the primary donation endpoint is temporarily unreachable, a visible
backup route keeps the (still-bounded) donation slice flowing — it never extends your configured
percentage and is never part of your own pool's failover.

## Safety-relevant settings

- **`[thermal].fan_max_pwm`** caps fan noise for home/quiet operation. The daemon cuts hash power
  before exceeding this cap; raising it is an explicit choice.
- Fresh images wait for your pool URL and worker. Set **`[mining].enabled = false`** to pause mining. Pool configuration cannot grant consent for a crash-cut gap; review the risk and confirm `--accept-crash-cut-gap` for the displayed Antminer device, revision, route and image.
- Voltage and frequency are bounded by per-chip silicon profiles with hard clamps you can't exceed
  from config.

For the full runtime model, see [`DCENTRALD_ARCHITECTURE.md`](DCENTRALD_ARCHITECTURE.md).
