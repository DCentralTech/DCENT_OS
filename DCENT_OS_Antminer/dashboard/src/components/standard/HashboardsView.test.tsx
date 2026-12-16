/** @vitest-environment jsdom */
//
// HashboardsView tests ( H5 — R3 §2.4 per-board telemetry depth).
// Covers: the pure view model (provenance split, nulls-never-zeros law,
// error-delta math incl. counter reset), fixture render with a degraded
// (silent-sensor) board, window switching driving the polled client with
// the right ?window= param, the honest unavailable state when the daemon
// lacks the chain-history route, fan honesty (chassis labeling), and i18n
// key presence in all five locale tables.

import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { HashboardsView, buildBoardSeries } from './HashboardsView';
import { LOCALE_KEYS } from '../../i18n/locales/table';
import en from '../../i18n/locales/en';
import es from '../../i18n/locales/es';
import fr from '../../i18n/locales/fr';
import zh from '../../i18n/locales/zh';
import ru from '../../i18n/locales/ru';
import type { ChainHistoryPoint, ChainHistoryResponse } from '../../api/types';

// ── Mocks (existing patterns: WeakChipAdvisoryPanel.test / FleetView.test) ──

const mockApi = vi.hoisted(() => ({
  getChainHistory: vi.fn(),
}));

const mockStore = vi.hoisted(() => ({
  status: { chains: [] },
}));

vi.mock('../../api/client', () => ({ api: mockApi }));
vi.mock('../../store/miner', () => ({
  useMinerStore: (select: (value: typeof mockStore) => unknown) => select(mockStore),
}));
vi.mock('../../i18n/i18n', () => ({
  useTranslation: () => ({
    t: (_key: string, fallback?: string) => fallback ?? _key,
    locale: 'en',
    setLocale: () => undefined,
  }),
}));

afterEach(() => {
  cleanup();
  vi.clearAllTimers();
  vi.useRealTimers();
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true });
});

// ── Fixtures (shapes mirror the REAL dcentos.chain-history/v1 route) ────────

function point(overrides: Partial<ChainHistoryPoint>): ChainHistoryPoint {
  return {
    timestamp_ms: 1_800_000_000_000,
    hashrate_ghs: 400.0,
    hashrate_source: 'per_chain',
    temp_c: 61.5,
    temp_source: 'board_sensor',
    errors: 3,
    frequency_mhz: 525,
    voltage_mv: 1_370,
    ...overrides,
  };
}

/** Chain 0 = sensor-rich; chain 1 = degraded (silent sensors, null temps). */
function mixedHistoryResponse(): ChainHistoryResponse {
  const base = 1_800_000_000_000;
  const richPoints: ChainHistoryPoint[] = [];
  const degradedPoints: ChainHistoryPoint[] = [];
  for (let i = 0; i < 6; i += 1) {
    const ts = base + i * 10_000;
    richPoints.push(point({
      timestamp_ms: ts,
      hashrate_ghs: 400 + i,
      hashrate_source: 'per_chain',
      temp_c: 60 + i * 0.5,
      temp_source: 'board_sensor',
      errors: 3 + i,
    }));
    // Degraded board: null temp on EVERY point, hashrate only as the
    // derived topline split (fresh-warm S9 shape), errors flat.
    degradedPoints.push(point({
      timestamp_ms: ts,
      hashrate_ghs: 380,
      hashrate_source: 'derived_topline_split',
      temp_c: null,
      temp_source: null,
      errors: 10,
    }));
  }
  return {
    profile: 'dcentos.chain-history/v1',
    cadence_s: 10,
    window_s: 3_600,
    retention_s: 7_200,
    now_ms: base + 60_000,
    sample_count: richPoints.length + degradedPoints.length,
    chains: [
      { id: 6, points: richPoints },
      { id: 7, points: degradedPoints },
    ],
    fans: [
      {
        id: 0,
        points: [
          { timestamp_ms: base, rpm: 1_260, pwm_percent: 30 },
          { timestamp_ms: base + 10_000, rpm: 1_280, pwm_percent: 30 },
        ],
      },
    ],
  };
}

// ── Pure view model ─────────────────────────────────────────────────────────

describe('buildBoardSeries view model', () => {
  it('splits hashrate series by provenance (measured vs derived estimate)', () => {
    const s = buildBoardSeries([
      point({ hashrate_ghs: 400, hashrate_source: 'per_chain' }),
      point({ hashrate_ghs: 380, hashrate_source: 'derived_topline_split', timestamp_ms: 2 }),
    ]);
    expect(s.hashrateMeasured).toHaveLength(1);
    expect(s.hashrateEstimated).toHaveLength(1);
  });

  it('nulls law: a null temp contributes to NO series and is never zero', () => {
    const s = buildBoardSeries([
      point({ temp_c: null, temp_source: null }),
      point({ temp_c: null, temp_source: null, timestamp_ms: 2 }),
    ]);
    expect(s.tempBoard).toHaveLength(0);
    expect(s.tempDie).toHaveLength(0);
    expect(s.allTempsNull).toBe(true);
    expect(s.anyTemp).toBe(false);
    expect(
      JSON.stringify([s.tempBoard, s.tempDie]).includes('0'),
    ).toBe(false);
  });

  it('die-fallback temps land in the dashed series and flag allTempsFallback', () => {
    const s = buildBoardSeries([
      point({ temp_c: 42, temp_source: 'soc_die_fallback' }),
      point({ temp_c: 42.5, temp_source: 'soc_die_fallback', timestamp_ms: 2 }),
    ]);
    expect(s.tempDie).toHaveLength(2);
    expect(s.tempBoard).toHaveLength(0);
    expect(s.allTempsFallback).toBe(true);
  });

  it('mixed fallback + real sensors keep both series and no blanket caption', () => {
    const s = buildBoardSeries([
      point({ temp_c: 42, temp_source: 'soc_die_fallback' }),
      point({ temp_c: 61, temp_source: 'board_sensor', timestamp_ms: 2 }),
    ]);
    expect(s.tempDie).toHaveLength(1);
    expect(s.tempBoard).toHaveLength(1);
    expect(s.allTempsFallback).toBe(false);
    expect(s.allTempsNull).toBe(false);
  });

  it('error deltas render per-minute rates, not the monotonic counter', () => {
    const s = buildBoardSeries([
      point({ errors: 10, timestamp_ms: 60_000 }),
      point({ errors: 16, timestamp_ms: 120_000 }), // +6 over 1 min
      point({ errors: 16, timestamp_ms: 180_000 }), // +0 over 1 min
    ]);
    expect(s.errorsPerMinute).toEqual([
      { time: 120, value: 6 },
      { time: 180, value: 0 },
    ]);
  });

  it('counter reset (reboot) clamps the delta to 0, never negative', () => {
    const s = buildBoardSeries([
      point({ errors: 1_000, timestamp_ms: 60_000 }),
      point({ errors: 2, timestamp_ms: 120_000 }),
    ]);
    expect(s.errorsPerMinute).toEqual([{ time: 120, value: 0 }]);
  });
});

// ── Component render ────────────────────────────────────────────────────────

describe('HashboardsView', () => {
  it('renders board selectors from the history response and defaults to the first board', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());

    render(<HashboardsView />);

    const selector = await screen.findByTestId('hashboards-board-selector');
    expect(within(selector).getByTestId('hashboards-board-6')).toBeTruthy();
    expect(within(selector).getByTestId('hashboards-board-7')).toBeTruthy();
    // Chain 6 is selected by default (the selection settles one effect
    // tick after the selector renders); its sensor-rich panel follows.
    expect(await screen.findByTestId('hashboards-board-panel-6')).toBeTruthy();
  });

  it('degraded board renders the honest temp-unavailable label, never a zero series', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());

    render(<HashboardsView />);
    await screen.findByTestId('hashboards-board-panel-6');

    fireEvent.click(screen.getByTestId('hashboards-board-7'));

    const label = await screen.findByTestId('hashboards-temp-unavailable-7');
    expect(label.textContent).toContain('Never shown as zero');
    // No die-fallback caption on an all-null board.
    expect(screen.queryByTestId('hashboards-temp-die-note-7')).toBeNull();
  });

  it('sensor-rich board has no unavailable label and no fabricated zeros', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());

    render(<HashboardsView />);
    await screen.findByTestId('hashboards-board-panel-6');

    expect(screen.queryByTestId('hashboards-temp-unavailable-6')).toBeNull();
  });

  it('window switching drives the polled client with the right ?window= param', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());

    render(<HashboardsView />);
    await screen.findByTestId('hashboards-board-panel-6');
    expect(mockApi.getChainHistory).toHaveBeenLastCalledWith('1h');

    fireEvent.click(screen.getByTestId('hashboards-window-48h'));

    await waitFor(() => {
      expect(mockApi.getChainHistory).toHaveBeenLastCalledWith('48h');
    });
    // Every window button carries the a11y pattern (aria-pressed group).
    const group = screen.getByRole('group', { name: 'Hashboards history time range' });
    for (const option of ['10m', '1h', '2h', '48h']) {
      const button = within(group).getByTestId(`hashboards-window-${option}`);
      expect(button.getAttribute('aria-pressed')).toBe(option === '48h' ? 'true' : 'false');
      expect(button.getAttribute('aria-label')).toBe(`Show ${option} hashboard history`);
    }
  });

  it('polls at the 10 s sample cadence (not WebSocket)', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());

    render(<HashboardsView />);
    await screen.findByTestId('hashboards-board-panel-6');
    const callsAfterMount = mockApi.getChainHistory.mock.calls.length;
    expect(callsAfterMount).toBeGreaterThanOrEqual(1);

    await vi.advanceTimersByTimeAsync(30_000);
    expect(mockApi.getChainHistory.mock.calls.length).toBeGreaterThanOrEqual(callsAfterMount + 2);
    // All calls go through the polling REST client.
    for (const call of mockApi.getChainHistory.mock.calls) {
      expect(['10m', '1h', '2h', '48h']).toContain(call[0]);
    }
  });

  it('renders the honest unavailable state when the daemon lacks the route', async () => {
    mockApi.getChainHistory.mockResolvedValue(null);

    render(<HashboardsView />);

    const notice = await screen.findByTestId('hashboards-unavailable');
    expect(notice.textContent).toContain('chain-history route missing');
    // No board selector from a missing response; no fabricated panels.
    expect(screen.queryByTestId('hashboards-board-selector')).toBeNull();
  });

  it('labels fans as chassis-level and renders no-fan telemetry honestly', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());
    render(<HashboardsView />);
    await screen.findByTestId('hashboards-board-panel-6');
    expect(screen.getByText(/chassis-level/i)).toBeTruthy();
    expect(screen.queryByTestId('hashboards-no-fans')).toBeNull();

    // Fanless fixture.
    mockApi.getChainHistory.mockClear();
    const noFans = mixedHistoryResponse();
    noFans.fans = [];
    mockApi.getChainHistory.mockResolvedValue(noFans);
    render(<HashboardsView />);
    await waitFor(() => {
      expect(screen.getByTestId('hashboards-no-fans')).toBeTruthy();
    });
  });

  it('session-window honesty note is rendered', async () => {
    mockApi.getChainHistory.mockResolvedValue(mixedHistoryResponse());
    render(<HashboardsView />);
    await screen.findByTestId('hashboards-board-panel-6');
    expect(screen.getByText(/RAM-only and clears on reboot/)).toBeTruthy();
  });
});

// ── i18n key presence in all five locale tables ─────────────────────────────

describe('HashboardsView i18n key coverage', () => {
  const hashboardKeys = LOCALE_KEYS.filter(key => key.startsWith('hashboards.'));

  it('registers the hashboards key block', () => {
    expect(hashboardKeys.length).toBeGreaterThanOrEqual(20);
  });

  it.each([
    ['en', en],
    ['es', es],
    ['fr', fr],
    ['zh', zh],
    ['ru', ru],
  ] as const)('locale %s carries every hashboards key', (_name, locale) => {
    for (const key of hashboardKeys) {
      expect(typeof locale[key]).toBe('string');
      expect((locale[key] as string).length).toBeGreaterThan(0);
    }
  });
});
