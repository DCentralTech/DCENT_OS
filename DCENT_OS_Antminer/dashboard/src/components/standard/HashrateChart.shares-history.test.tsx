// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { StatusResponse } from '../../api/types';
import type { ChartSeries } from '../common/SvgChart';
import { FIXTURES } from '../../dev/mockFixtures';
import { useMinerStore } from '../../store/miner';
import { HashrateChart } from './HashrateChart';

const plot = vi.hoisted(() => vi.fn());

vi.mock('../../api/client', () => ({
  api: { getRollingMetrics: vi.fn().mockResolvedValue(null) },
}));
vi.mock('../common/SvgChart', () => ({
  SvgChart: ({ series }: { series: ChartSeries[] }) => {
    plot(series);
    return null;
  },
}));

afterEach(() => {
  cleanup();
  useMinerStore.setState({ status: null, hashrateHistory: [], tempHistory: [], powerHistory: [] });
  vi.useRealTimers();
  plot.mockClear();
});

function sharePoints() {
  const series: ChartSeries[] = plot.mock.lastCall?.[0] ?? [];
  return series.find(item => item.label === 'Shares/min')?.data ?? [];
}

function latestSharePoint() {
  const points = sharePoints();
  return points[points.length - 1];
}

describe('accepted-share chart sampling', () => {
  it('continues to plot interval deltas after the real hashrate ring fills', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const status = FIXTURES['/api/status'] as StatusResponse;
    const capacity = 1440;
    const firstMs = 1_795_266_000_000;
    const intervalMs = 10_000;
    const endMs = firstMs + (capacity - 1) * intervalMs;
    const sampleAt = (timeMs: number, accepted: number) => {
      vi.setSystemTime(timeMs);
      useMinerStore.getState().setStatus({ ...status, accepted });
      useMinerStore.getState().pushHistory(200_000, 45, 3200);
    };

    for (let index = 0; index < capacity; index++) {
      sampleAt(firstMs + index * intervalMs, 100);
    }
    expect(useMinerStore.getState().hashrateHistory).toHaveLength(capacity);
    await act(async () => { render(<HashrateChart />); });
    fireEvent.click(screen.getByRole('checkbox', { name: 'Toggle shares series' }));
    expect(sharePoints()).toMatchObject([{ time: endMs / 1000, value: 0 }]);

    act(() => sampleAt(endMs + intervalMs, 105));
    expect(useMinerStore.getState().hashrateHistory).toHaveLength(capacity);
    expect(latestSharePoint()).toMatchObject({ time: (endMs + intervalMs) / 1000, value: 30 });

    act(() => {
      useMinerStore.getState().setStatus({ ...status, accepted: 108 });
    });
    expect(sharePoints()).toHaveLength(2);
    act(() => sampleAt(endMs + 2 * intervalMs, 108));
    expect(latestSharePoint()).toMatchObject({ time: (endMs + 2 * intervalMs) / 1000, value: 18 });

    act(() => sampleAt(endMs + 2 * intervalMs, 109));
    expect(sharePoints()).toHaveLength(3);
    act(() => sampleAt(endMs + 3 * intervalMs, 112));
    expect(latestSharePoint()?.value).toBe(24);

    act(() => sampleAt(endMs + 4 * intervalMs, 1));
    expect(latestSharePoint()?.value).toBe(0);
    act(() => sampleAt(endMs + 5 * intervalMs, 4));
    expect(latestSharePoint()?.value).toBe(18);
  });
});
