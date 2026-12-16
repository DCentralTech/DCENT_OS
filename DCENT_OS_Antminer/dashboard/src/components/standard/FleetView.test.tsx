/** @vitest-environment jsdom */

import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { FleetControllerSnapshot, FleetResponse } from '../../api/fleet';
import { FleetView } from './FleetView';

const mockFleetApi = vi.hoisted(() => ({
  listFleetMiners: vi.fn(),
  getFleetRolloutState: vi.fn(),
  identifyLocalMiner: vi.fn(),
  identifyRemoteMiner: vi.fn(),
}));

vi.mock('../../api/fleet', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/fleet')>();
  return {
    ...actual,
    listFleetMiners: mockFleetApi.listFleetMiners,
    getFleetRolloutState: mockFleetApi.getFleetRolloutState,
    identifyLocalMiner: mockFleetApi.identifyLocalMiner,
    identifyRemoteMiner: mockFleetApi.identifyRemoteMiner,
  };
});

vi.mock('../../i18n/i18n', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../i18n/i18n')>();
  return { ...actual, useTranslation: () => ({ t: (key: string, fallback?: string) => fallback ?? key }) };
});

afterEach(() => {
  cleanup();
  localStorage.clear();
});

beforeEach(() => {
  vi.clearAllMocks();
  mockFleetApi.getFleetRolloutState.mockResolvedValue(null);
  mockFleetApi.identifyLocalMiner.mockRejectedValue(new Error('offline'));
  mockFleetApi.identifyRemoteMiner.mockRejectedValue(new Error('offline'));
});

describe('FleetView telemetry-source honesty', () => {
  it('renders no average temperature measurement when the fleet API returns no rows', async () => {
    const unavailable: FleetResponse = {
      generated_at_ms: Date.UTC(2026, 5, 30, 12, 0, 0),
      source: 'api_unavailable',
      source_label: 'Fleet API unavailable',
      demo: false,
      message: 'Fleet endpoint unavailable. Demo miners are hidden.',
      miners: [],
    };
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(unavailable);

    render(<FleetView />);

    const notice = within(await screen.findByTestId('fleet-source-notice'));
    expect(notice.getByText('Fleet API unavailable')).toBeTruthy();
    const summary = within(screen.getByTestId('fleet-summary'));
    const averageTempLabel = summary.getByText('Average Temp');
    expect(averageTempLabel).toBeTruthy();
    expect(averageTempLabel.closest('.fleet-summary-card')?.textContent).toContain('—');
    expect(screen.queryByText('0.0 C')).toBeNull();
  });

  it('labels demo fleet rows as a static fixture, not live telemetry', async () => {
    const demoFleet: FleetResponse = {
      generated_at_ms: Date.UTC(2026, 5, 30, 12, 0, 0),
      source: 'demo',
      source_label: 'Demo fixture',
      demo: true,
      miners: [
        {
          id: 'demo-s9',
          hostname: 'demo-s9',
          ip: '192.0.2.10',
          model: 'Antminer S9',
          hashrate_ghs: 13_500,
          temp_c: 52,
          fan_pwm: 25,
          status: 'alive',
          last_seen_ms: Date.UTC(2026, 5, 30, 11, 59, 0),
        },
      ],
    };
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(demoFleet);

    render(<FleetView />);

    expect(await screen.findByText('Demo fleet data')).toBeTruthy();
    expect(screen.getByText('This is a static demo fixture, not live miner telemetry.')).toBeTruthy();
    expect(screen.getByTestId('fleet-row-demo-s9')).toBeTruthy();
  });
});

describe('FleetView fleet-controller rollout wiring', () => {
  function controllerSnapshot(overrides: Partial<FleetControllerSnapshot> = {}): FleetControllerSnapshot {
    return {
      generated_at_ms: Date.UTC(2026, 9, 8, 12, 0, 0),
      source_label: 'dcent-fleet-controller',
      rings: [
        { campaign: 'camp-1', ring: 0, phase: 'green' },
        { campaign: 'camp-1', ring: 1, phase: 'running' },
        { campaign: 'camp-2', ring: 0, phase: 'halted' },
      ],
      haltedCampaigns: ['camp-2'],
      egressRefusedTotal: 0,
      knownDevices: 50,
      enrolledDevices: 47,
      ...overrides,
    };
  }

  function controllerFleet(): FleetResponse {
    return {
      generated_at_ms: Date.UTC(2026, 9, 8, 12, 0, 0),
      source: 'api',
      source_label: 'dcent-fleet-controller',
      demo: false,
      miners: [
        {
          id: 'ctrl-s9-00',
          hostname: 'miner-sim-00',
          ip: '192.0.2.50',
          model: 'S9',
          hashrate_ghs: 13_500,
          temp_c: 61.5,
          fan_pwm: null, // controller honesty: no fan telemetry in DeviceStatus v1
          status: 'alive',
          last_seen_ms: 4_000,
          pool_target_difficulty: null,
          achieved_difficulty: null,
        },
      ],
    };
  }

  it('renders ring phase badges and the halt banner from the controller snapshot', async () => {
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(controllerFleet());
    mockFleetApi.getFleetRolloutState.mockResolvedValueOnce(controllerSnapshot());

    render(<FleetView />);

    const section = within(await screen.findByTestId('fleet-rollout-section'));
    expect(section.getByText('Fleet Rollout')).toBeTruthy();
    expect(screen.getByTestId('fleet-rollout-ring-camp-1-0').textContent).toContain('Green');
    expect(screen.getByTestId('fleet-rollout-ring-camp-1-1').textContent).toContain('Running');
    expect(screen.getByTestId('fleet-rollout-ring-camp-2-0').textContent).toContain('HALTED');
    const halted = screen.getByTestId('fleet-rollout-halted');
    expect(halted.textContent).toContain('no further rings will be dispatched');
    expect(halted.textContent).toContain('camp-2');
    // Posture chips: the no-egress stance is visible, zero refused.
    expect(screen.getByTestId('fleet-rollout-egress').textContent).toContain('0');
    expect(screen.getByTestId('fleet-rollout-known').textContent).toContain('50');
    expect(screen.getByTestId('fleet-rollout-enrolled').textContent).toContain('47');
  });

  it('renders fan PWM as an honest dash when the controller has no fan telemetry', async () => {
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(controllerFleet());

    render(<FleetView />);

    const row = await screen.findByTestId('fleet-row-ctrl-s9-00');
    expect(row.textContent).not.toContain('0%');
    const fanCell = row.querySelector('[data-label="Fan PWM"]');
    expect(fanCell?.textContent).toBe('—');
  });

  it('shows the honest empty state when the controller publishes no rollout series', async () => {
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(controllerFleet());
    mockFleetApi.getFleetRolloutState.mockResolvedValueOnce(
      controllerSnapshot({ rings: [], haltedCampaigns: [] }),
    );

    render(<FleetView />);

    expect(await screen.findByTestId('fleet-rollout-empty')).toBeTruthy();
    expect(screen.getByText('No active rollouts reported')).toBeTruthy();
    expect(screen.queryByTestId('fleet-rollout-halted')).toBeNull();
  });

  it('flags rollout state as unavailable — never healthy — when the controller /metrics is down', async () => {
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(controllerFleet());
    mockFleetApi.getFleetRolloutState.mockResolvedValueOnce('unavailable');

    render(<FleetView />);

    const unavailable = within(await screen.findByTestId('fleet-rollout-unavailable'));
    expect(unavailable.getByText('Rollout state unavailable')).toBeTruthy();
    expect(screen.queryByTestId('fleet-rollout-table')).toBeNull();
    expect(screen.queryByTestId('fleet-rollout-empty')).toBeNull();
  });

  it('hides the rollout panel entirely when no controller is configured', async () => {
    mockFleetApi.listFleetMiners.mockResolvedValueOnce(controllerFleet());
    // beforeEach default: getFleetRolloutState -> null

    render(<FleetView />);

    await screen.findByTestId('fleet-row-ctrl-s9-00');
    expect(screen.queryByTestId('fleet-rollout-section')).toBeNull();
  });
});
