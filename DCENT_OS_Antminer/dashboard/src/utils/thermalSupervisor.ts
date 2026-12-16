// Thermal-supervisor honesty helpers (Omega P3-37).
//
// The thermal supervisor (`/api/thermal/supervisor`) is an OPTIONAL diagnostic
// + escalation layer that is OFF by default. The dashboard must surface that
// disabled/empty state honestly — never render it in a way that implies active
// thermal protection that isn't there. It must also carry the load-bearing
// die-fallback caveat: when no per-board PCB/chip sensors are read, the SoC-die
// fallback is the only temperature source, and the die runs far cooler than the
// chip junction, so the supervisor's >=70 °C "dangerous" board-panic escalation
// can never fire from die temperature alone.
//
// Pure logic only (no React) so it is unit-testable under the node-env vitest
// config, mirroring utils/health.ts and utils/format.ts.
import type { ThermalSupervisorSnapshot, BoardStateSnapshot, HydroCustodySnapshot } from '../api/types';

export type ThermalSupervisorAvailability = 'unavailable' | 'disabled' | 'active';

/** Diagnostic inter-chip imbalance summary — only meaningful while active. */
export interface ThermalImbalanceView {
  /** Worst inter-chip die-temp spread (°C), or null until >= 2 valid sensors. */
  worst: number | null;
  /** Diagnostic flag threshold (°C) in effect. */
  threshold: number;
  /** true when any board (or the worst aggregate) exceeded the threshold. */
  flagged: boolean;
  boards: BoardStateSnapshot[];
}

export interface ThermalSupervisorView {
  /** Honest top-line state for the status chip. */
  availability: ThermalSupervisorAvailability;
  /**
   * True when the supervisor is reading NO per-board PCB/chip temperature
   * sensors (`board_states` empty). In that regime the SoC-die fallback is the
   * only temperature source, so the supervisor's >=70 °C "dangerous"
   * board-panic alert cannot fire — surface as an honest caveat. True whether
   * the supervisor is off (default) or on-but-no-board-temps.
   */
  dieFallbackCaveat: boolean;
  /** Inter-chip imbalance diagnostic — null unless the supervisor is active. */
  imbalance: ThermalImbalanceView | null;
  /**
   * Hydro coolant-custody row (round-5 lane L-O §4.2) — null on air units
   * (no hydro platform: an absent capability, never a false). On a hydro
   * unit the values are measured-or-None: absent feeds stay null and the
   * gate badge tells the truth (armed / latched cause).
   */
  hydro: HydroCoolantView | null;
}

/** Honest view of the hydro owner's published custody (§4.2 dashboard row). */
export interface HydroCoolantView {
  inletC: number | null;
  outletC: number | null;
  deltaC: number | null;
  /** 'armed' or the latched cutoff cause label. */
  gate: string;
  /** Permit verdict: 'granted' or the refusal reason label. */
  permit: string;
  frozenWatchdogTrips: number;
}

/**
 * Map the hydro custody snapshot to the view. Absent-or-null on an air unit
 * maps to null (the dashboard shows no coolant row at all — absent
 * capability); measured-or-None fields pass through unchanged.
 */
export function classifyHydroCustody(
  hydro: HydroCustodySnapshot | null | undefined,
): HydroCoolantView | null {
  if (!hydro) return null;
  const gate =
    hydro.gate_state === 'armed'
      ? 'armed'
      : `latched: ${hydro.gate_state.latched.cause}`;
  const permit = hydro.permit === 'granted' ? 'granted' : `refused: ${hydro.permit.refused.reason}`;
  return {
    inletC: hydro.hydro_inlet_c ?? null,
    outletC: hydro.hydro_outlet_c ?? null,
    deltaC: hydro.delta_c ?? null,
    gate,
    permit,
    frozenWatchdogTrips: hydro.frozen_watchdog_trips,
  };
}

/**
 * Map a raw `/api/thermal/supervisor` snapshot (or null when unreachable) to an
 * honest view model. Never fabricates protection: a disabled/empty snapshot maps
 * to `availability: 'disabled'` with the imbalance diagnostic suppressed.
 */
export function classifyThermalSupervisor(
  snap: ThermalSupervisorSnapshot | null | undefined,
): ThermalSupervisorView {
  if (!snap) {
    return { availability: 'unavailable', dieFallbackCaveat: false, imbalance: null, hydro: null };
  }

  const boards = snap.board_states ?? [];
  // No per-board PCB/chip sensors supervised → only the SoC-die fallback is
  // available for the >=70 °C escalation, which therefore cannot fire.
  const dieFallbackCaveat = boards.length === 0;

  if (!snap.enabled) {
    return { availability: 'disabled', dieFallbackCaveat, imbalance: null, hydro: null };
  }

  const worst = snap.worst_chip_imbalance_c;
  const flagged =
    boards.some(b => b.chip_imbalance_flagged) ||
    (worst !== null && worst !== undefined && worst >= snap.chip_imbalance_threshold_c);

  return {
    availability: 'active',
    dieFallbackCaveat,
    imbalance: {
      worst: worst ?? null,
      threshold: snap.chip_imbalance_threshold_c,
      flagged,
      boards,
    },
    hydro: classifyHydroCustody(snap.hydro),
  };
}
