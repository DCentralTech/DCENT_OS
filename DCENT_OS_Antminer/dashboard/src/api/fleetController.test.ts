// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  getFleetControllerBase,
  mapControllerMinersResponse,
  mapControllerPoolStats,
  normalizeFleetControllerBase,
  parseControllerMetrics,
  parsePrometheusSamples,
  setFleetControllerBase,
} from './fleetController';

beforeEach(() => {
  localStorage.clear();
});
afterEach(() => {
  localStorage.clear();
});

// ---------------------------------------------------------------------------
// Base-URL config
// ---------------------------------------------------------------------------

describe('fleet controller base URL config', () => {
  it('normalizes trailing slashes and accepts a bare loopback origin', () => {
    expect(normalizeFleetControllerBase('http://127.0.0.1:8085///')).toBe('http://127.0.0.1:8085');
    expect(normalizeFleetControllerBase('  http://203.0.113.5:9000  ')).toBe('http://203.0.113.5:9000');
    expect(normalizeFleetControllerBase('https://fleet.lan:8443')).toBe('https://fleet.lan:8443');
  });

  it('empty input unconfigures (empty string, not an error)', () => {
    expect(normalizeFleetControllerBase('')).toBe('');
    expect(normalizeFleetControllerBase('   ')).toBe('');
  });

  it('refuses non-http schemes, paths and query garbage loudly', () => {
    expect(() => normalizeFleetControllerBase('ftp://x:1')).toThrow(/http/);
    expect(() => normalizeFleetControllerBase('203.0.113.5:9000')).toThrow(/http/);
    expect(() => normalizeFleetControllerBase('http://fleet.lan:9000/api')).toThrow(/bare origin/);
    expect(() => normalizeFleetControllerBase('not a url')).toThrow();
  });

  it('round-trips through localStorage and clears back to unconfigured', () => {
    expect(getFleetControllerBase()).toBe('');
    expect(setFleetControllerBase('http://127.0.0.1:8085/')).toBe('http://127.0.0.1:8085');
    expect(getFleetControllerBase()).toBe('http://127.0.0.1:8085');
    expect(setFleetControllerBase('')).toBe('');
    expect(getFleetControllerBase()).toBe('');
    expect(localStorage.getItem('dcentos-fleet-controller-base')).toBeNull();
  });

  it('invalid saves throw instead of persisting garbage', () => {
    setFleetControllerBase('http://127.0.0.1:8085');
    expect(() => setFleetControllerBase('javascript:alert(1)')).toThrow();
    expect(getFleetControllerBase()).toBe('http://127.0.0.1:8085');
  });
});

// ---------------------------------------------------------------------------
// /api/fleet/miners mapping (controller as-built fixture, httpd.rs shapes)
// ---------------------------------------------------------------------------

/** Byte-shape fixture mirroring dcent-fleet-controller httpd.rs FleetResponse. */
const controllerMinersBody = {
  generated_at_ms: 1_762_000_000_000,
  miners: [
    {
      id: 'a1' + 'b2'.repeat(31), // sha256-prefixed device id shape (64 hex)
      hostname: 'miner-sim-00',
      ip: '127.0.0.1',
      model: 'S9',
      hashrate_ghs: 13_500, // 13.5 TH/s mapped controller-side
      temp_c: 61.5, // max of temps_c
      fan_pwm: null, // honest absence — DeviceStatus v1 has no fan telemetry
      status: 'alive',
      last_seen_ms: 10_000,
      pool_target_difficulty: null,
      achieved_difficulty: null,
    },
    {
      id: 'dead'.padEnd(64, '0'),
      hostname: 'miner-sim-01',
      ip: '127.0.0.1',
      model: 'S19',
      hashrate_ghs: 0,
      temp_c: 0,
      fan_pwm: null,
      status: 'dead', // last-seen past the controller's 90 s window
      last_seen_ms: 500_000,
      pool_target_difficulty: null,
      achieved_difficulty: null,
    },
  ],
  source: 'api',
  source_label: 'dcent-fleet-controller',
  demo: false,
};

describe('controller /api/fleet/miners mapping', () => {
  it('maps the controller contract onto FleetResponse with honest nulls', () => {
    const mapped = mapControllerMinersResponse(controllerMinersBody);
    expect(mapped.source).toBe('api');
    expect(mapped.source_label).toBe('dcent-fleet-controller');
    expect(mapped.demo).toBe(false);
    expect(mapped.miners).toHaveLength(2);

    const alive = mapped.miners[0];
    expect(alive.hashrate_ghs).toBe(13_500);
    expect(alive.temp_c).toBe(61.5);
    expect(alive.fan_pwm).toBeNull('fan telemetry is absent, not zero');
    expect(alive.status).toBe('alive');
    expect(alive.pool_target_difficulty).toBeNull();
    expect(alive.achieved_difficulty).toBeNull();

    const dead = mapped.miners[1];
    expect(dead.status).toBe('dead');
    expect(dead.last_seen_ms).toBe(500_000);
    // No collected status -> the controller reports 0 honestly; mapping must
    // not invent fan/temp values on top of that.
    expect(dead.hashrate_ghs).toBe(0);
    expect(dead.fan_pwm).toBeNull();
  });

  it('keeps a numeric fan_pwm when a future controller ships telemetry', () => {
    const body = {
      ...controllerMinersBody,
      miners: [{ ...controllerMinersBody.miners[0], fan_pwm: 42 }],
    };
    expect(mapControllerMinersResponse(body).miners[0].fan_pwm).toBe(42);
  });

  it('defaults the source label to the controller identity', () => {
    const body = { ...controllerMinersBody, source_label: undefined };
    expect(mapControllerMinersResponse(body).source_label).toBe('dcent-fleet-controller');
  });

  it('rejects malformed bodies loudly (missing fields / bad rows)', () => {
    expect(() => mapControllerMinersResponse(null)).toThrow();
    expect(() => mapControllerMinersResponse({ miners: [] })).toThrow(/missing required fields/);
    expect(() => mapControllerMinersResponse({
      ...controllerMinersBody,
      miners: [{ ...controllerMinersBody.miners[0], hashrate_ghs: 'fast' }],
    })).toThrow(/missing required fields/);
    expect(() => mapControllerMinersResponse({
      ...controllerMinersBody,
      miners: [{ ...controllerMinersBody.miners[0], status: 'vibrating' }],
    })).toThrow(/missing required fields/);
  });
});

// ---------------------------------------------------------------------------
// /api/fleet/pool-stats mapping
// ---------------------------------------------------------------------------

/** Fixture mirroring the controller's FleetPoolStatsResponse (no stats.miners). */
const controllerPoolStatsBody = {
  schema: 'dcentos.fleet-pool-stats/v1',
  status: 'ok',
  source: 'dcent-fleet-controller',
  generated_at_s: 1_762_000_000,
  stats: {
    miner_count: 3,
    connected_miners: 2,
    stale_miners: 1,
    donating_miners: 0,
    shares_submitted: 0,
    shares_accepted: 0,
    shares_rejected: 0,
    shares_unresolved: 0,
    pending_submit_dropped: 0,
    jobs_received: 0,
    failover_switches: 0,
    acceptance_rate: null,
    pools: [
      {
        pool_url: 'stratum+tcp://one.example:3333',
        miner_count: 2,
        connected_miners: 2,
        donating_miners: 0,
        shares_submitted: 0,
        shares_accepted: 0,
        shares_rejected: 0,
        shares_unresolved: 0,
        jobs_received: 0,
        average_difficulty: null,
        acceptance_rate: null,
      },
    ],
  },
  limitations: [
    'share counters are 0: DeviceStatus v1 carries no share telemetry',
    'acceptance_rate is null until share telemetry exists',
  ],
};

describe('controller /api/fleet/pool-stats mapping', () => {
  it('materializes the omitted stats.miners array as empty (not null)', () => {
    const mapped = mapControllerPoolStats(controllerPoolStatsBody);
    expect(Array.isArray(mapped.stats.miners)).toBe(true);
    expect(mapped.stats.miners).toEqual([]);
    expect(mapped.stats.pools).toHaveLength(1);
    expect(mapped.stats.pools[0].pool_url).toBe('stratum+tcp://one.example:3333');
    expect(mapped.stats.pools[0].miner_count).toBe(2);
    expect(mapped.stats.connected_miners).toBe(2);
    expect(mapped.stats.stale_miners).toBe(1);
    expect(mapped.stats.acceptance_rate).toBeNull('declared absent, not faked');
    expect(mapped.limitations).toHaveLength(2);
  });

  it('keeps a real per-miner snapshot array when a future controller ships one', () => {
    const body = {
      ...controllerPoolStatsBody,
      stats: { ...controllerPoolStatsBody.stats, miners: [{ miner_id: 'x' }] },
    };
    expect(mapControllerPoolStats(body).stats.miners).toEqual([{ miner_id: 'x' }]);
  });

  it('rejects bodies without a stats object', () => {
    expect(() => mapControllerPoolStats({})).toThrow(/missing stats/);
    expect(() => mapControllerPoolStats('nope')).toThrow();
  });
});

// ---------------------------------------------------------------------------
// /metrics parsing (rollout state + posture gauges)
// ---------------------------------------------------------------------------

/** /metrics fixture in the controller's exact render shape (httpd.rs). */
const controllerMetricsText = [
  '# TYPE dcent_fleet_device_up gauge',
  'dcent_fleet_device_up{device_id="a1",board_target="am1-s9"} 1',
  'dcent_fleet_device_up{device_id="b2",board_target="am2-s19"} 0',
  '# TYPE dcent_fleet_hashrate_ths gauge',
  'dcent_fleet_hashrate_ths{device_id="a1"} 13.5',
  '# TYPE dcent_fleet_watts gauge',
  'dcent_fleet_watts{device_id="a1"} 780',
  '# TYPE dcent_fleet_max_temp_c gauge',
  'dcent_fleet_max_temp_c{device_id="a1"} 61.5',
  '# TYPE dcent_fleet_enrolled_devices gauge',
  'dcent_fleet_enrolled_devices 3',
  '# TYPE dcent_fleet_egress_refused_total counter',
  'dcent_fleet_egress_refused_total 0',
  '# TYPE dcent_fleet_known_devices gauge',
  'dcent_fleet_known_devices 2',
  '# TYPE dcent_fleet_rollout_state gauge',
  'dcent_fleet_rollout_state{campaign="camp-1",ring="0"} 2',
  'dcent_fleet_rollout_state{campaign="camp-1",ring="1"} 1',
  'dcent_fleet_rollout_state{campaign="camp-2",ring="0"} 3',
].join('\n');

describe('prometheus text parsing', () => {
  it('extracts labeled samples for one family and skips everything else', () => {
    const samples = parsePrometheusSamples(controllerMetricsText, 'dcent_fleet_device_up');
    expect(samples).toHaveLength(2);
    expect(samples[0].labels).toEqual({ device_id: 'a1', board_target: 'am1-s9' });
    expect(samples[0].value).toBe(1);
  });

  it('returns [] for a family that is not present', () => {
    expect(parsePrometheusSamples(controllerMetricsText, 'dcent_fleet_absent')).toEqual([]);
  });

  it('ignores malformed value lines rather than guessing', () => {
    const nasty = 'dcent_fleet_rollout_state{campaign="x",ring="0"} NaN\njunk';
    expect(parsePrometheusSamples(nasty, 'dcent_fleet_rollout_state')).toEqual([]);
  });
});

describe('controller /metrics snapshot', () => {
  it('maps phase codes 0-3 to ring phases and collects posture gauges', () => {
    const snap = parseControllerMetrics(controllerMetricsText);
    expect(snap.rings.map((r) => [r.campaign, r.ring, r.phase])).toEqual([
      ['camp-1', 0, 'green'],
      ['camp-1', 1, 'running'],
      ['camp-2', 0, 'halted'],
    ]);
    expect(snap.haltedCampaigns).toEqual(['camp-2']);
    expect(snap.knownDevices).toBe(2);
    expect(snap.enrolledDevices).toBe(3);
    expect(snap.egressRefusedTotal).toBe(0);
  });

  it('treats an unknown phase code as unknown, never silently healthy', () => {
    const text = 'dcent_fleet_rollout_state{campaign="c",ring="0"} 9';
    const snap = parseControllerMetrics(text);
    expect(snap.rings[0].phase).toBe('unknown');
    expect(snap.haltedCampaigns).toEqual([]);
  });

  it('reports zero rings honestly when no rollout series are published', () => {
    // The engine only publishes rollout series while a campaign is tracked —
    // an empty list must survive to the UI as "no active rollouts".
    const snap = parseControllerMetrics('# TYPE dcent_fleet_known_devices gauge\ndcent_fleet_known_devices 5\n');
    expect(snap.rings).toEqual([]);
    expect(snap.haltedCampaigns).toEqual([]);
    expect(snap.knownDevices).toBe(5);
  });
});
