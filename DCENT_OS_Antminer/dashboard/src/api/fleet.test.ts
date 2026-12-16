// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mockApiFetch = vi.hoisted(() => vi.fn());

vi.mock('./client', () => ({
  apiFetch: mockApiFetch,
}));

import {
  getFleetRolloutState,
  listFleetMiners,
  getFleetPoolStats,
} from './fleet';
import { setFleetControllerBase } from './fleetController';

const controllerMinersBody = {
  generated_at_ms: 1_762_000_000_000,
  miners: [
    {
      id: 'ctrl-1',
      hostname: 'miner-sim-00',
      ip: '192.0.2.50',
      model: 'S9',
      hashrate_ghs: 13_500,
      temp_c: 61.5,
      fan_pwm: null,
      status: 'alive',
      last_seen_ms: 4_000,
      pool_target_difficulty: null,
      achieved_difficulty: null,
    },
  ],
  source: 'api',
  source_label: 'dcent-fleet-controller',
  demo: false,
};

const controllerPoolStatsBody = {
  schema: 'dcentos.fleet-pool-stats/v1',
  status: 'ok',
  source: 'dcent-fleet-controller',
  generated_at_s: 1_762_000_000,
  stats: {
    miner_count: 1,
    connected_miners: 1,
    stale_miners: 0,
    donating_miners: 0,
    shares_submitted: 0,
    shares_accepted: 0,
    shares_rejected: 0,
    shares_unresolved: 0,
    pending_submit_dropped: 0,
    jobs_received: 0,
    failover_switches: 0,
    acceptance_rate: null,
    pools: [],
  },
  limitations: ['share counters are 0: DeviceStatus v1 carries no share telemetry'],
};

function okResponse(body: unknown, contentType = 'application/json'): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': contentType } });
}

beforeEach(() => {
  localStorage.clear();
  mockApiFetch.mockReset();
  vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
});

describe('listFleetMiners controller wiring', () => {
  it('reads the controller first when a base URL is configured', async () => {
    setFleetControllerBase('http://127.0.0.1:8085');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce(okResponse(controllerMinersBody));

    const response = await listFleetMiners();

    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe(
      'http://127.0.0.1:8085/api/fleet/miners',
    );
    expect(mockApiFetch).not.toHaveBeenCalled();
    expect(response.source).toBe('api');
    expect(response.source_label).toBe('dcent-fleet-controller');
    expect(response.miners[0].fan_pwm).toBeNull();
  });

  it('falls back to the same-origin device endpoint when the controller is unreachable', async () => {
    setFleetControllerBase('http://127.0.0.1:9'); // nothing listens there in jsdom
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new TypeError('fetch failed'));
    const local = { ...controllerMinersBody, source_label: 'Local miner API', miners: [{ ...controllerMinersBody.miners[0], id: 'local-1', fan_pwm: 25 }] };
    mockApiFetch.mockResolvedValueOnce(okResponse(local));

    const response = await listFleetMiners();

    expect(mockApiFetch).toHaveBeenCalledWith('/api/fleet/miners');
    expect(response.source_label).toBe('Local miner API');
    expect(response.miners[0].fan_pwm).toBe(25);
  });

  it('wraps total failure in the honest api_unavailable response (demo stays hidden)', async () => {
    setFleetControllerBase('http://127.0.0.1:9');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new TypeError('fetch failed'));
    mockApiFetch.mockRejectedValueOnce(new Error('daemon down'));

    const response = await listFleetMiners();

    expect(response.source).toBe('api_unavailable');
    expect(response.demo).toBe(false);
    expect(response.miners).toEqual([]);
    expect(response.message).toContain('daemon down');
    expect(response.message).toContain('Demo miners are hidden');
  });

  it('stays byte-for-byte on the local path when no controller is configured', async () => {
    const local = { ...controllerMinersBody, miners: [] };
    mockApiFetch.mockResolvedValueOnce(okResponse(local));

    const response = await listFleetMiners();

    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(mockApiFetch).toHaveBeenCalledWith('/api/fleet/miners');
    expect(response.miners).toEqual([]);
  });

  it('rejects a controller body that does not satisfy the contract (falls back, does not render garbage)', async () => {
    setFleetControllerBase('http://127.0.0.1:8085');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce(okResponse({ miners: 'nope' }));
    mockApiFetch.mockResolvedValueOnce(okResponse({ ...controllerMinersBody, miners: [] }));

    const response = await listFleetMiners();

    expect(response.miners).toEqual([]);
    expect(mockApiFetch).toHaveBeenCalledTimes(1);
  });
});

describe('getFleetPoolStats controller wiring', () => {
  it('maps the controller response (no stats.miners) instead of nulling it', async () => {
    setFleetControllerBase('http://127.0.0.1:8085');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce(okResponse(controllerPoolStatsBody));

    const stats = await getFleetPoolStats();

    expect(stats).not.toBeNull();
    expect(stats?.source).toBe('dcent-fleet-controller');
    expect(stats?.stats.miners).toEqual([]);
    expect(stats?.stats.pools).toEqual([]);
    expect(stats?.limitations).toHaveLength(1);
  });

  it('falls back to the same-origin endpoint on controller failure', async () => {
    setFleetControllerBase('http://127.0.0.1:9');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new TypeError('fetch failed'));
    const local = { ...controllerPoolStatsBody, source: 'local', stats: { ...controllerPoolStatsBody.stats, miners: [] } };
    mockApiFetch.mockResolvedValueOnce(okResponse(local));

    const stats = await getFleetPoolStats();

    expect(stats?.source).toBe('local');
  });
});

describe('getFleetRolloutState', () => {
  it('returns null when no controller is configured (rollout panel hidden)', async () => {
    expect(await getFleetRolloutState()).toBeNull();
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it('parses ring phases from the controller /metrics text', async () => {
    setFleetControllerBase('http://127.0.0.1:8085');
    const metricsText = [
      '# TYPE dcent_fleet_known_devices gauge',
      'dcent_fleet_known_devices 2',
      '# TYPE dcent_fleet_enrolled_devices gauge',
      'dcent_fleet_enrolled_devices 2',
      '# TYPE dcent_fleet_egress_refused_total counter',
      'dcent_fleet_egress_refused_total 0',
      '# TYPE dcent_fleet_rollout_state gauge',
      'dcent_fleet_rollout_state{campaign="camp-1",ring="0"} 3',
      'dcent_fleet_rollout_state{campaign="camp-1",ring="1"} 0',
    ].join('\n');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce(
      new Response(metricsText, { status: 200, headers: { 'Content-Type': 'text/plain; version=0.0.4' } }),
    );

    const snapshot = await getFleetRolloutState();

    expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe('http://127.0.0.1:8085/metrics');
    expect(snapshot?.rings.map((r) => r.phase)).toEqual(['halted', 'pending']);
    expect(snapshot?.haltedCampaigns).toEqual(['camp-1']);
    expect(snapshot?.egressRefusedTotal).toBe(0);
  });

  it("returns 'unavailable' on an unreachable controller (honest unknown, not green)", async () => {
    setFleetControllerBase('http://127.0.0.1:9');
    (globalThis.fetch as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new TypeError('fetch failed'));
    expect(await getFleetRolloutState()).toBe('unavailable');
  });
});
