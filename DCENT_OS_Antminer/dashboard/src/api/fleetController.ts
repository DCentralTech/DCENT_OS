// Fleet-controller API client (E4 §3.4 / D7, F7 wiring leg).
//
// dcent-fleet-controller serves a read-only loopback/LAN HTTP surface with
// three endpoints (DCENT_OS_Antminer/dcentrald/dcent-fleet-controller/src/httpd.rs):
//
//   GET /api/fleet/miners     -> the dashboard FleetMiner contract (PR-048)
//   GET /api/fleet/pool-stats -> the dashboard FleetPoolStats contract
//   GET /metrics              -> Prometheus text (the ONLY rollout-state surface)
//
// The controller is NOT the device daemon: it is unauthenticated, read-only,
// and exposes no writes. Requests therefore use a plain `fetch` with a short
// hard timeout — deliberately NOT `apiFetch`, which attaches this unit's
// daemon auth headers and fires daemon-connected/disconnected events for the
// LOCAL dcentrald. A down controller must degrade to the existing same-origin
// fleet path, not trip the daemon-off banner.
//
// Contract mapping (controller as-built vs the dashboard contract in fleet.ts):
//
//   fan_pwm            controller serves `null` (not in DeviceStatus v1) —
//                      mapped through as `null`, never invented as 0
//   pool_target_difficulty / achieved_difficulty
//                      controller serves `null` until the device status
//                      envelope extends (declared, not faked)
//   stats.miners       controller OMITS the per-miner snapshot array (no share
//                      telemetry in DeviceStatus v1) — mapped to `[]` so the
//                      pool-stats consumer merges nothing rather than nulling
//                      the whole response
//   rollout state      no dedicated JSON endpoint exists; phase codes ride the
//                      Prometheus text `dcent_fleet_rollout_state{campaign,ring}`
//                      (0=pending 1=running 2=green 3=halted) and are parsed here

import type {
  FleetMiner,
  FleetMinerStatus,
  FleetPoolMinerSnapshot,
  FleetPoolRollup,
  FleetPoolStats,
  FleetPoolStatsResponse,
  FleetResponse,
} from './fleet';

// ---------------------------------------------------------------------------
// Operator runtime config (browser-local, mirroring the FleetDiscovery
// manual-IP pinning pattern — the daemon does not know about the controller)
// ---------------------------------------------------------------------------

const FLEET_CONTROLLER_KEY = 'dcentos-fleet-controller-base';

/** Normalized controller base URL ('' = no controller configured). */
export function getFleetControllerBase(): string {
  try {
    const raw = localStorage.getItem(FLEET_CONTROLLER_KEY);
    if (raw) return normalizeFleetControllerBase(raw);
  } catch {
    /* storage unavailable — behave as unconfigured */
  }
  return '';
}

/**
 * Validate + persist a controller base URL (`http://host:port`). Returns the
 * normalized form, or '' when the input is empty (unconfigures the page).
 * Throws on anything that is not an http(s) URL — the controller surface is
 * plain HTTP on the operator LAN today, but https is accepted so a future
 * TLS-terminating proxy in front of it needs no settings migration.
 */
export function setFleetControllerBase(input: string): string {
  const normalized = normalizeFleetControllerBase(input);
  if (normalized) {
    localStorage.setItem(FLEET_CONTROLLER_KEY, normalized);
  } else {
    localStorage.removeItem(FLEET_CONTROLLER_KEY);
  }
  return normalized;
}

/** Trim, strip trailing slashes; reject non-http(s) schemes loudly. */
export function normalizeFleetControllerBase(input: string): string {
  const trimmed = input.trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new Error('Controller URL must start with http:// or https://');
  }
  try {
    // Re-serialize through URL to drop accidental path/query garbage.
    const parsed = new URL(trimmed);
    if (parsed.pathname && parsed.pathname !== '/') {
      throw new Error('Controller URL must be a bare origin (http://host:port)');
    }
    return parsed.origin;
  } catch (err) {
    if (err instanceof Error && err.message.includes('bare origin')) throw err;
    throw new Error('Controller URL is not a valid http(s) origin');
  }
}

// ---------------------------------------------------------------------------
// Fetch helper (hard timeout, no daemon auth, no daemon events)
// ---------------------------------------------------------------------------

const CONTROLLER_TIMEOUT_MS = 5000;

async function controllerFetch(base: string, path: string, accept: string): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CONTROLLER_TIMEOUT_MS);
  try {
    return await fetch(`${base}${path}`, {
      method: 'GET',
      headers: { Accept: accept },
      signal: controller.signal,
      cache: 'no-store',
    });
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// /api/fleet/miners — validate + map to the dashboard contract
// ---------------------------------------------------------------------------

function isControllerMinerStatus(value: unknown): value is FleetMinerStatus {
  // The controller marks devices `alive` | `dead` only (last-seen window);
  // `starting` is a local-daemon-only state.
  return value === 'alive' || value === 'dead' || value === 'starting';
}

/**
 * Validate a controller `/api/fleet/miners` body and map it to the dashboard
 * `FleetResponse` contract. Fan PWM / difficulty fields pass their honest
 * `null` through — the controller does not have that telemetry (DeviceStatus
 * v1) and the UI renders "—", never an invented number.
 */
export function mapControllerMinersResponse(raw: unknown): FleetResponse {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Controller fleet response is not an object');
  }
  const body = raw as Partial<FleetResponse>;
  if (typeof body.generated_at_ms !== 'number' || !Array.isArray(body.miners)) {
    throw new Error('Controller fleet response is missing required fields');
  }

  const miners: FleetMiner[] = body.miners.map((entry) => {
    if (!entry || typeof entry !== 'object') {
      throw new Error('Controller fleet row is not an object');
    }
    const row = entry as Partial<FleetMiner>;
    if (
      typeof row.id !== 'string' ||
      typeof row.hostname !== 'string' ||
      typeof row.ip !== 'string' ||
      typeof row.model !== 'string' ||
      typeof row.hashrate_ghs !== 'number' ||
      typeof row.temp_c !== 'number' ||
      !isControllerMinerStatus(row.status) ||
      typeof row.last_seen_ms !== 'number' ||
      (row.fan_pwm !== null && row.fan_pwm !== undefined && typeof row.fan_pwm !== 'number')
    ) {
      throw new Error('Controller fleet row is missing required fields');
    }
    return {
      id: row.id,
      hostname: row.hostname,
      ip: row.ip,
      model: row.model,
      hashrate_ghs: row.hashrate_ghs,
      temp_c: row.temp_c,
      // Honest absence: the controller has no fan telemetry (DeviceStatus v1).
      fan_pwm: typeof row.fan_pwm === 'number' ? row.fan_pwm : null,
      status: row.status,
      last_seen_ms: row.last_seen_ms,
      pool_target_difficulty: row.pool_target_difficulty ?? null,
      achieved_difficulty: row.achieved_difficulty ?? null,
    };
  });

  return {
    generated_at_ms: body.generated_at_ms,
    miners,
    source: 'api',
    source_label: body.source_label ?? 'dcent-fleet-controller',
    demo: false,
  };
}

/** Fetch the fleet inventory from a configured controller. Throws on failure. */
export async function fetchControllerFleetMiners(base: string): Promise<FleetResponse> {
  const response = await controllerFetch(base, '/api/fleet/miners', 'application/json');
  if (!response.ok) {
    throw new Error(`Controller /api/fleet/miners returned ${response.status}`);
  }
  return mapControllerMinersResponse(await response.json());
}

// ---------------------------------------------------------------------------
// /api/fleet/pool-stats — validate + map (stats.miners absent -> [])
// ---------------------------------------------------------------------------

function finiteNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function countOrZero(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

/**
 * Validate a controller `/api/fleet/pool-stats` body and map it to the
 * dashboard contract. The controller groups by `pool_url` from device status
 * but has NO share telemetry, so every counter is 0 and — unlike the local
 * daemon — it omits `stats.miners` entirely; the mapping materializes an
 * empty array so the consumer's merge is a no-op instead of a null-out.
 */
export function mapControllerPoolStats(raw: unknown): FleetPoolStatsResponse {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Controller pool-stats response is not an object');
  }
  const body = raw as Partial<FleetPoolStatsResponse>;
  const stats = body.stats as Partial<FleetPoolStats> | undefined;
  if (!stats || typeof stats !== 'object') {
    throw new Error('Controller pool-stats response is missing stats');
  }
  const pools: FleetPoolRollup[] = Array.isArray(stats.pools)
    ? stats.pools.map((pool) => ({
        pool_url: typeof pool.pool_url === 'string' ? pool.pool_url : '',
        miner_count: countOrZero(pool.miner_count),
        connected_miners: countOrZero(pool.connected_miners),
        donating_miners: countOrZero(pool.donating_miners),
        shares_submitted: countOrZero(pool.shares_submitted),
        shares_accepted: countOrZero(pool.shares_accepted),
        shares_rejected: countOrZero(pool.shares_rejected),
        shares_unresolved: countOrZero(pool.shares_unresolved),
        jobs_received: countOrZero(pool.jobs_received),
        average_difficulty: finiteNumber(pool.average_difficulty),
        acceptance_rate: finiteNumber(pool.acceptance_rate),
      }))
    : [];

  const miners: FleetPoolMinerSnapshot[] = Array.isArray(stats.miners)
    ? (stats.miners as FleetPoolMinerSnapshot[])
    : []; // controller omits the array — declared absence, mapped to []

  return {
    schema: body.schema ?? 'dcentos.fleet-pool-stats/v1',
    status: body.status ?? 'ok',
    source: body.source ?? 'dcent-fleet-controller',
    generated_at_s: typeof body.generated_at_s === 'number' ? body.generated_at_s : 0,
    stats: {
      miner_count: countOrZero(stats.miner_count),
      connected_miners: countOrZero(stats.connected_miners),
      stale_miners: countOrZero(stats.stale_miners),
      donating_miners: countOrZero(stats.donating_miners),
      shares_submitted: countOrZero(stats.shares_submitted),
      shares_accepted: countOrZero(stats.shares_accepted),
      shares_rejected: countOrZero(stats.shares_rejected),
      shares_unresolved: countOrZero(stats.shares_unresolved),
      pending_submit_dropped: countOrZero(stats.pending_submit_dropped),
      jobs_received: countOrZero(stats.jobs_received),
      failover_switches: countOrZero(stats.failover_switches),
      acceptance_rate: finiteNumber(stats.acceptance_rate),
      pools,
      miners,
    },
    limitations: Array.isArray(body.limitations) ? body.limitations : [],
  };
}

/** Fetch pool stats from a configured controller. Throws on failure. */
export async function fetchControllerPoolStats(base: string): Promise<FleetPoolStatsResponse> {
  const response = await controllerFetch(base, '/api/fleet/pool-stats', 'application/json');
  if (!response.ok) {
    throw new Error(`Controller /api/fleet/pool-stats returned ${response.status}`);
  }
  return mapControllerPoolStats(await response.json());
}

// ---------------------------------------------------------------------------
// /metrics — Prometheus text parsing (rollout state + fleet posture counters)
// ---------------------------------------------------------------------------

export type FleetRolloutPhase = 'pending' | 'running' | 'green' | 'halted' | 'unknown';

export interface FleetRolloutRing {
  campaign: string;
  ring: number;
  phase: FleetRolloutPhase;
}

/** Rollout + posture snapshot derived from the controller's /metrics text. */
export interface FleetControllerSnapshot {
  generated_at_ms: number;
  source_label: string;
  /** Ring states grouped per campaign (sorted campaign asc, ring asc). */
  rings: FleetRolloutRing[];
  /** Campaigns with at least one ring halted (the halt the UI must surface). */
  haltedCampaigns: string[];
  /** `dcent_fleet_egress_refused_total` — the no-egress posture, made visible. */
  egressRefusedTotal: number;
  /** `dcent_fleet_known_devices` gauge. */
  knownDevices: number;
  /** `dcent_fleet_enrolled_devices` gauge. */
  enrolledDevices: number;
}

/** Phase codes emitted by the controller's FleetMetrics::render. */
const ROLLOUT_PHASE_CODES: Record<number, FleetRolloutPhase> = {
  0: 'pending',
  1: 'running',
  2: 'green',
  3: 'halted',
};

/**
 * Minimal Prometheus text-exposition reader: one pass, returns samples for a
 * metric family as `{ labels, value }`. Handles the controller's exact shape
 * (`# TYPE` comment lines, `name{label="v",...} value`) — not a general
 * Prometheus parser by design; unknown syntax lines are skipped, never
 * guessed.
 */
export function parsePrometheusSamples(
  text: string,
  family: string,
): Array<{ labels: Record<string, string>; value: number }> {
  const samples: Array<{ labels: Record<string, string>; value: number }> = [];
  const prefix = `${family}{`;
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    let labelText = '';
    let valueText = '';
    if (trimmed.startsWith(prefix)) {
      // Labeled form: family{label="v",...} value
      const labelEnd = trimmed.indexOf('}', prefix.length);
      if (labelEnd < 0) continue;
      labelText = trimmed.slice(prefix.length, labelEnd);
      valueText = trimmed.slice(labelEnd + 1).trim();
    } else if (trimmed.startsWith(`${family} `)) {
      // Bare form: family value (the posture gauges carry no labels)
      valueText = trimmed.slice(family.length).trim();
    } else {
      continue;
    }
    const value = Number.parseFloat(valueText);
    if (!Number.isFinite(value)) continue;
    const labels: Record<string, string> = {};
    const labelRe = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"/g;
    let match: RegExpExecArray | null;
    while ((match = labelRe.exec(labelText)) !== null) {
      labels[match[1]] = match[2].replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
    samples.push({ labels, value });
  }
  return samples;
}

/** Parse the controller /metrics text into the rollout + posture snapshot. */
export function parseControllerMetrics(text: string): FleetControllerSnapshot {
  const rings: FleetRolloutRing[] = parsePrometheusSamples(text, 'dcent_fleet_rollout_state')
    .map(({ labels, value }) => {
      const phaseCode = Number.isInteger(value) ? value : Number.NaN;
      return {
        campaign: labels.campaign ?? '',
        ring: Number.parseInt(labels.ring ?? '', 10),
        phase: ROLLOUT_PHASE_CODES[phaseCode] ?? 'unknown',
      };
    })
    .filter((ring) => ring.campaign !== '' && Number.isFinite(ring.ring))
    .sort((a, b) => a.campaign.localeCompare(b.campaign) || a.ring - b.ring);

  const gauge = (family: string): number => {
    const samples = parsePrometheusSamples(text, family);
    return samples.length > 0 ? samples[samples.length - 1].value : 0;
  };

  return {
    generated_at_ms: Date.now(),
    source_label: 'dcent-fleet-controller',
    rings,
    haltedCampaigns: [...new Set(rings.filter((r) => r.phase === 'halted').map((r) => r.campaign))],
    egressRefusedTotal: gauge('dcent_fleet_egress_refused_total'),
    knownDevices: gauge('dcent_fleet_known_devices'),
    enrolledDevices: gauge('dcent_fleet_enrolled_devices'),
  };
}

/**
 * Fetch the controller /metrics text and derive the rollout snapshot.
 * Throws on failure. NOTE (honesty): an empty `rings` list means the
 * controller is currently reporting NO rollout series — the engine only
 * publishes `dcent_fleet_rollout_state` while a campaign is being tracked;
 * the UI says exactly that, it does not invent a "green" fleet.
 */
export async function fetchControllerSnapshot(base: string): Promise<FleetControllerSnapshot> {
  const response = await controllerFetch(base, '/metrics', 'text/plain; version=0.0.4');
  if (!response.ok) {
    throw new Error(`Controller /metrics returned ${response.status}`);
  }
  return parseControllerMetrics(await response.text());
}
