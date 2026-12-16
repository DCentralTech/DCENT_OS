// WebSocket + polling data hook — connects WS, falls back to REST polling

import { useEffect, useRef } from 'react';
import { wsManager } from '../api/websocket';
import { api } from '../api/client';
import { useMinerStore, useMinerActions } from '../store/miner';
import { wsBridge } from '../store/wsBridge';
import type { StatusResponse } from '../api/types';
import { getLiveWallWatts } from '../utils/power';

const POLL_INTERVAL_MS = 5000;
const STATS_POLL_INTERVAL_MS = 10000; // Stats less frequently than status
// If the WS transport reads "live" but no telemetry has been *stored* for this long,
// the stats publisher has wedged while log / mining_sync frames keep markWsFrame()
// fresh — resume the REST fallback instead of freezing the dashboard while it shows
// LIVE. Comfortably above the stats push cadence so a healthy WS never trips it.
const STALE_TELEMETRY_MS = 15000;

export function useMinerData() {
  // P3-6: subscribe only to the (stable) action functions, not the whole store.
  // A bare `useMinerStore()` re-rendered App on every telemetry tick; the hook
  // uses these actions only inside effects. Reactive state is read imperatively
  // via `useMinerStore.getState()` (below) or with a focused selector (`mode`).
  const store = useMinerActions();
  const mode = useMinerStore(s => s.mode);
  const pollTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  const statsPollTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  const lastHistoryPush = useRef(0);
  const statusPollErrorShown = useRef(false);
  const statsPollErrorShown = useRef(false);
  const autotunerPollErrorShown = useRef(false);
  const nightModeErrorShown = useRef(false);

  // Process incoming WebSocket messages
  useEffect(() => {
    const unsub = wsBridge.subscribe((batch) => {
      store.markWsFrame(batch.at);

      const statsMessage = batch.latest.stats;
      if (statsMessage) {
        const msg = statsMessage;
        statusPollErrorShown.current = false;
        // Merge WS partial update into existing status — preserve fields
        // not present in the WS message (uptime_s, firmware_version, mode).
        const prev = useMinerStore.getState().status;
        const liveChains = Array.isArray(msg.chains) ? msg.chains : (prev?.chains ?? []);
        // The daemon is untrusted: a partial / version-skewed stats frame can omit
        // `fans` (and a previous status can lack `fans`). Guard both accesses like
        // `chains` above — an unguarded `msg.fans.per_fan` throws inside this WS
        // listener AFTER markWsFrame() (line ~32) has already run, which freezes all
        // telemetry while the transport chip still reads LIVE and the REST fallback
        // stays suppressed (it early-returns while transport === 'ws-live').
        const fans = msg.fans
          ? (msg.fans.per_fan
              ? msg.fans
              : { ...msg.fans, per_fan: prev?.fans?.per_fan })
          : (prev?.fans ?? { pwm: 0, rpm: 0 });
        const baseStatus: StatusResponse = prev ?? {
          hashrate_ghs: msg.hashrate_ghs,
          hashrate_5s_ghs: msg.hashrate_5s_ghs,
          accepted: msg.accepted,
          rejected: msg.rejected,
          uptime_s: 0,
          firmware_version: '---',
          mode: useMinerStore.getState().mode,
          chains: liveChains,
          fans,
          pool: msg.pool,
        };
        store.setStatus({
          ...baseStatus,
          hashrate_ghs: msg.hashrate_ghs,
          hashrate_5s_ghs: msg.hashrate_5s_ghs,
          accepted: msg.accepted,
          rejected: msg.rejected,
          chains: liveChains,
          fans,
          pool: msg.pool ?? prev?.pool,
        }, 'ws');

        const prevStats = useMinerStore.getState().stats;
        if (prevStats?.power) {
          const prevPower = prevStats.power;
          const prevStatsChains = Array.isArray(prevStats.chains) ? prevStats.chains : [];
          const prevWallWatts = 'wall_watts' in prevPower ? prevPower.wall_watts : undefined;
          const prevBtuH = 'btu_h' in prevPower ? prevPower.btu_h : undefined;
          const prevWattCap = 'watt_cap' in prevPower ? prevPower.watt_cap : undefined;
          const prevPowerSource = 'source' in prevPower ? prevPower.source : undefined;
          const prevPowerSourceDetail = 'source_detail' in prevPower ? prevPower.source_detail : undefined;
          const prevLivePowerAvailable = 'live_power_available' in prevPower ? prevPower.live_power_available : undefined;
          const prevPowerModeled = 'modeled' in prevPower ? prevPower.modeled : undefined;
          const prevPowerNote = 'note' in prevPower ? prevPower.note : undefined;
          const prevPowerCalibrated = 'calibrated' in prevPower ? prevPower.calibrated : undefined;
          const prevPowerCalibrationMultiplier =
            'calibration_multiplier' in prevPower ? prevPower.calibration_multiplier : undefined;
          store.setStats({
            ...prevStats,
            hashrate_ghs: msg.hashrate_ghs,
            hashrate_ths: msg.hashrate_ghs / 1000,
            chains: liveChains.map((liveChain) => {
              const chain = prevStatsChains.find((candidate) => candidate.id === liveChain.id);
              if (!chain) {
                return {
                  ...liveChain,
                  voltage_v: liveChain.voltage_mv / 1000,
                  hashrate_ths: liveChain.hashrate_ghs / 1000,
                  accepted: 0,
                  rejected: 0,
                  hw_errors: 0,
                };
              }
              return {
                ...chain,
                chips: liveChain.chips,
                frequency_mhz: liveChain.frequency_mhz,
                voltage_mv: liveChain.voltage_mv,
                voltage_v: liveChain.voltage_mv / 1000,
                temp_c: liveChain.temp_c,
                hashrate_ghs: liveChain.hashrate_ghs,
                hashrate_ths: liveChain.hashrate_ghs / 1000,
                errors: liveChain.errors,
                status: liveChain.status,
              };
            }),
            fans,
            power: {
              ...prevPower,
              watts: msg.power_watts ?? prevPower.watts,
              wall_watts: msg.wall_watts ?? prevWallWatts,
              efficiency_jth: msg.efficiency_jth ?? prevPower.efficiency_jth,
              btu_h: msg.btu_h ?? prevBtuH,
              source: msg.power_source ?? prevPowerSource,
              source_detail: msg.power_source_detail ?? prevPowerSourceDetail,
              live_power_available: msg.live_power_available ?? prevLivePowerAvailable,
              modeled: msg.power_modeled ?? prevPowerModeled,
              note: msg.power_note ?? prevPowerNote,
              calibrated: msg.power_calibrated ?? prevPowerCalibrated,
              calibration_multiplier: msg.power_calibration_multiplier ?? prevPowerCalibrationMultiplier,
              watt_cap: msg.watt_cap ?? prevWattCap,
            },
          });
        }

        // Push to history ring buffer every 10s (first push is immediate)
        // This fills the chart quickly on page load instead of waiting 60s.
        const now = Date.now();
        const isFirstPush = lastHistoryPush.current === 0;
        if (isFirstPush || now - lastHistoryPush.current > 10000) {
          lastHistoryPush.current = now;
          // temp_c === 0 is the "board unpowered / asleep" sentinel (see ChainState
          // docs), not a real 0 °C reading. Averaging it in under-reports the true
          // temperature (e.g. [61, 63, 0] -> 41 instead of ~62). Average only boards
          // that are actually reporting a temperature.
          const reportingChains = liveChains.filter((c) => (c.temp_c ?? 0) > 0);
          const avgTemp = reportingChains.length > 0
            ? reportingChains.reduce((s, c) => s + c.temp_c, 0) / reportingChains.length
            : 0;
          const statsState = useMinerStore.getState().stats;
          const wsPower = getLiveWallWatts({
            watts: msg.power_watts,
            wall_watts: msg.wall_watts,
            source: msg.power_source,
            source_detail: msg.power_source_detail,
            live_power_available: msg.live_power_available,
            modeled: msg.power_modeled,
            note: msg.power_note,
            calibrated: msg.power_calibrated,
            calibration_multiplier: msg.power_calibration_multiplier,
          });
          const power = wsPower > 0 ? wsPower : getLiveWallWatts(statsState?.power);
          store.pushHistory(msg.hashrate_ghs, avgTemp, power);
        }
      }

      const heaterMessage = batch.latest.heaterStatus;
      if (heaterMessage) {
        const msg = heaterMessage;
        const previousHeaterStatus = useMinerStore.getState().heaterStatus;
        const noiseBackedByRpm =
          msg.noise_source === 'tach_estimate' ||
          (!!msg.fans?.rpm_feedback_available && (msg.fans.rpm ?? 0) > 0);
        const heaterWsHasPowerProvenance =
          msg.power_source !== undefined ||
          msg.power_source_detail !== undefined ||
          msg.live_power_available !== undefined ||
          msg.power_modeled !== undefined ||
          msg.power_note !== undefined ||
          msg.power_calibrated !== undefined ||
          msg.power_calibration_multiplier !== undefined;
        // Legacy-daemon fallback: old heater_status frames lacked REST power provenance.
        store.setHeaterStatus({
          ...previousHeaterStatus,
          power_watts: msg.power_watts,
          wall_watts: msg.wall_watts ?? previousHeaterStatus?.wall_watts,
          btu_h: msg.btu_h,
          source: heaterWsHasPowerProvenance ? msg.power_source : 'static_model_fallback',
          power_source_detail: heaterWsHasPowerProvenance
            ? msg.power_source_detail
            : 'static_power_fallback_from_miner_state',
          live_power_available: heaterWsHasPowerProvenance
            ? (msg.live_power_available ?? false)
            : false,
          power_modeled: heaterWsHasPowerProvenance ? (msg.power_modeled ?? true) : true,
          power_note: heaterWsHasPowerProvenance
            ? msg.power_note
            : 'Heater WebSocket power lacks live provenance; REST /api/home/status provides live wall-power labels.',
          calibrated: heaterWsHasPowerProvenance ? msg.power_calibrated : false,
          calibration_multiplier: heaterWsHasPowerProvenance
            ? (msg.power_calibration_multiplier ?? null)
            : null,
          noise_db: noiseBackedByRpm ? msg.noise_db : null,
          noise_source: msg.noise_source ?? 'unavailable_no_rpm_feedback',
          noise_note: msg.noise_note ?? 'Noise unavailable until fan RPM is reported',
          fans: msg.fans ?? previousHeaterStatus?.fans,
          airflow_cfm: msg.airflow_cfm,
          preset: msg.preset,
          // The REST room observation carries its identity and age together.
          room_temp_c: previousHeaterStatus?.room_temp_source !== undefined
            ? previousHeaterStatus.room_temp_c
            : msg.room_temp_c,
          cost_today_usd: msg.cost_today_usd,
          sats_today: msg.sats_today,
          night_mode_active: msg.night_mode_active,
          night_mode_starts_in_s: msg.night_mode_starts_in_s,
          // A WS heater frame doesn't carry hashrate; hardcoding 0 clobbered the
          // REST-sourced value (GET /api/home/status), making the heater read
          // "0 GH/s / not earning" whenever `status` was momentarily null. Preserve
          // the prior value (line ~196 already does this for `fans`).
          hashrate_ghs: previousHeaterStatus?.hashrate_ghs ?? 0,
        });
      }

      const autotunerStatusMessage = batch.latest.autotunerStatus;
      if (autotunerStatusMessage) {
        const msg = autotunerStatusMessage;
        store.setAutotunerStatus(msg.payload);
      }

      // Handle log messages from dcentrald
      for (const msg of batch.logs) {
        store.pushLog(msg.level, msg.source, msg.message);
      }
    });

    return unsub;
  }, []);

  useEffect(() => {
    const id = setInterval(() => {
      useMinerStore.getState().refreshTransportState(Date.now());
    }, 1000);
    return () => clearInterval(id);
  }, []);

  // WS carries telemetry. Recheck the REST-only operational verdict while WS is live.
  useEffect(() => {
    let active = true;
    let inFlightEpoch: number | null = null;
    const poll = async () => {
      const ts = useMinerStore.getState();
      // Only suppress the REST fallback when the WS is live AND telemetry is actually
      // fresh. A wedged stats publisher (frames still arriving as logs) would otherwise
      // keep transport === 'ws-live' forever and freeze the dashboard.
      const telemetryStale =
        ts.lastUpdate === 0 || Date.now() - ts.lastUpdate > STALE_TELEMETRY_MS;
      const freshWs = ts.transport === 'ws-live' && !telemetryStale;
      if (freshWs && ts.lastRestPollAt > 0 && Date.now() - ts.lastRestPollAt < STALE_TELEMETRY_MS) return;
      const epoch = ts.statusEpoch;
      if (inFlightEpoch === epoch) return;
      inFlightEpoch = epoch;
      const isCurrent = () => active && epoch === useMinerStore.getState().statusEpoch;
      if (!freshWs) store.setWsConnected(false);
      try {
        const status = await api.getStatus();
        if (!isCurrent()) return;
        const chains = Array.isArray(status.chains) ? status.chains : [];
        statusPollErrorShown.current = false;
        store.setStatus({ ...status, chains }); // setStatus no longer overwrites mode (fixed in store)
        store.markRestPoll(Date.now());
        api.getAutotunerStatus().then(autotunerStatus => {
          if (!isCurrent()) return;
          autotunerPollErrorShown.current = false;
          store.setAutotunerStatus(autotunerStatus);
        }).catch(() => {
          if (!isCurrent()) return;
          if (!autotunerPollErrorShown.current) {
            autotunerPollErrorShown.current = true;
            store.addToast('Autotuner status unavailable; retrying in background', 'warning');
          }
        });

        // Push to history ring buffer from REST poll too (every 10s)
        const now = Date.now();
        const isFirstPush = lastHistoryPush.current === 0;
        if (isFirstPush || now - lastHistoryPush.current > 10000) {
          lastHistoryPush.current = now;
          // Exclude the temp_c === 0 "unpowered / asleep" sentinel (as in the WS path)
          // so recorded history isn't dragged down by an unpowered board.
          const reportingChains = chains.filter((c) => (c.temp_c ?? 0) > 0);
          const avgTemp = reportingChains.length > 0
            ? reportingChains.reduce((s, c) => s + c.temp_c, 0) / reportingChains.length
            : 0;
          const statsState = useMinerStore.getState().stats;
          const power = getLiveWallWatts(statsState?.power);
          store.pushHistory(status.hashrate_ghs, avgTemp, power);
        }
      } catch {
        if (!isCurrent()) return;
        if (useMinerStore.getState().status?.mining_operation) store.setStatus(null);
        if (!freshWs) store.setWsConnected(false);
        store.refreshTransportState(Date.now());
        if (!statusPollErrorShown.current) {
          statusPollErrorShown.current = true;
          store.addToast('Live telemetry unavailable; retrying status poll', 'warning');
        }
      } finally {
        if (inFlightEpoch === epoch) inFlightEpoch = null;
      }
    };

    let wasConnected = wsManager.connected;
    let reconnecting = false;
    const unsubConnection = wsManager.onConnectionChange(({ connected }) => {
      if (!connected) {
        if (wasConnected) {
          store.setStatus(null);
          reconnecting = true;
        }
        store.setWsConnected(false);
        store.refreshTransportState(Date.now());
      } else if (!wasConnected && reconnecting) {
        store.setStatus(null);
        reconnecting = false;
        void poll();
      }
      wasConnected = connected;
    });
    wsManager.connect();
    pollTimer.current = setInterval(poll, POLL_INTERVAL_MS);
    poll(); // immediate first fetch

    return () => {
      active = false;
      unsubConnection();
      if (pollTimer.current) clearInterval(pollTimer.current);
      store.setStatus(null);
    };
  }, []);

  // Stats polling (power, efficiency, per-chain details)
  useEffect(() => {
    const pollStats = async () => {
      try {
        const stats = await api.getStats();
        statsPollErrorShown.current = false;
        store.setStats(stats);
      } catch {
        // Heater mode can run on firmware where the detailed stats endpoint is absent.
        if (useMinerStore.getState().mode !== 'heater' && !statsPollErrorShown.current) {
          statsPollErrorShown.current = true;
          store.addToast('Detailed stats unavailable; showing latest status telemetry', 'warning');
        }
      }
    };

    statsPollTimer.current = setInterval(pollStats, STATS_POLL_INTERVAL_MS);
    pollStats(); // immediate first fetch

    return () => { if (statsPollTimer.current) clearInterval(statsPollTimer.current); };
  }, []);

  // Load initial data — toast on failure (once, not every poll)
  useEffect(() => {
    api.getSystemInfo().then(store.setSystemInfo).catch(() => {
      store.addToast('Could not load system info', 'warning');
    });
  }, []);

  useEffect(() => {
    if (mode !== 'heater') {
      return;
    }

    let cancelled = false;

    // Heater-data load failures are NOT user-actionable errors — they happen
    // routinely on firmware/preview environments that don't expose the heater
    // endpoints. Toasts here are pure noise for a beta operator. Instead, leave
    // the store values at their defaults (heaterPresets falls back to the
    // built-in Quiet/Balanced/Comfort set via useHeaterPresets; heaterStatus /
    // nightMode stay null) and let the Basic-mode components render their
    // graceful inline "waiting for telemetry" fallback shells. Toasts stay
    // reserved for genuine user-actionable errors.
    api.getHeaterPresets().then(r => {
      if (!cancelled) {
        if (Array.isArray(r.presets)) {
          useMinerStore.getState().setHeaterPresets(r.presets);
        }
        useMinerStore.getState().setHeaterPresetScope(r.scope ?? null);
      }
    }).catch(() => {
      /* silent — PowerPresets falls back to default presets */
    });

    api.getNightMode().then(nightMode => {
      if (!cancelled) {
        nightModeErrorShown.current = false;
        useMinerStore.getState().setNightMode(nightMode);
      }
    }).catch(() => {
      /* silent — night mode is informational; NightModePill simply hides */
    });

    let heaterPollPending = false;
    const pollHeaterStatus = async () => {
      if (heaterPollPending) return;
      heaterPollPending = true;
      try {
        const status = await api.getHeaterStatus();
        if (!cancelled) useMinerStore.getState().setHeaterStatus(status);
      } catch {
        const store = useMinerStore.getState();
        const previous = store.heaterStatus;
        if (!cancelled && previous?.room_temp_source !== undefined) {
          store.setHeaterStatus({
            ...previous,
            room_temp_c: null,
            room_temp_source: null,
            room_temp_age_s: null,
            room_temp_age_ms: null,
          });
        }
      } finally {
        heaterPollPending = false;
      }
    };
    void pollHeaterStatus();
    const heaterTimer = setInterval(pollHeaterStatus, POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      clearInterval(heaterTimer);
    };
  }, [mode]);
}
