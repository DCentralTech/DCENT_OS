# Media

Dashboard screenshots live here. The dashboard has three modes — **Heating**, **Standard**,
and **Advanced** — captured against the D-Central Orange (`#FAA500`) design system.

| File | Shows |
| --- | --- |
| `dashboard-heater.png` | Heating mode — room-temp thermostat, BTU/h output, "earning sats while heating" ledger, quiet-first presets (Boost / Away / Quiet) |
| `dashboard-standard.png` | Standard mode — live hashrate, silicon telemetry, current-block hero, shares and pool state |
| `companion-chat.png` | Companion chat — ask "my miner is noisy" and it offers to enable quiet mode (local-LLM, takes real actions with explicit Run-it consent) |
| `autotuner-tune-by-priority.png` | Autotuner "Tune by Priority" — power / hashrate / fan / heat / efficiency modes + honest before→after predicted estimate |

> These captures predate the mode rename. They show the dashboard running against the mock preview server
> (`dashboard/scripts/preview-with-mocks.py`) — sample data only; no real wallet, worker, or
> operator details are shown. A Advanced-mode capture will be added once its
> preview-render issue is resolved.

[Support D-Central's open-source mining work](https://d-central.tech/fund/)
