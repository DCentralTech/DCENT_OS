// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import type { ThermalPowerPostureResponse } from '../../api/types';
import { FIXTURES } from '../../dev/mockFixtures';
import { useMinerStore } from '../../store/miner';
import { ThermalPowerPostureCard } from './ThermalPowerPostureCard';

vi.mock('../../api/client', () => ({ api: { getThermalPowerPosture: vi.fn() } }));

const query = vi.mocked(api.getThermalPowerPosture);
const base = FIXTURES['/api/thermal/posture'] as ThermalPowerPostureResponse;
const sample = { available: true, temp_c: 0, age_ms: 150, source: 'zynq_xadc' } as const;
const absent = { available: false, temp_c: null, age_ms: null, source: 'zynq_xadc' } as const;

function idle(control_board?: ThermalPowerPostureResponse['thermal']['control_board']): ThermalPowerPostureResponse {
  return {
    ...base,
    status: 'unknown',
    thermal: {
      ...base.thermal,
      available: false,
      reason: 'No current hashboard temperature samples.',
      avg_temp_c: null,
      max_temp_c: null,
      hottest_chain_id: null,
      valid_chain_count: 0,
      missing_chain_count: 0,
      chains: [],
      control_board,
    },
  };
}

const unit = (temperatureUnit: 'C' | 'F') => {
  useMinerStore.setState(state => ({ settings: { ...state.settings, temperatureUnit } }));
};

const mount = async (variant: 'full' | 'compact' = 'full') => {
  await act(async () => { render(<ThermalPowerPostureCard variant={variant} />); });
};

const advance = async (milliseconds: number) => {
  await act(async () => { await vi.advanceTimersByTimeAsync(milliseconds); });
};

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
  query.mockReset();
  unit('C');
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe('S23e passive control-board temperature', () => {
  it('shows genuine zero in the selected unit without supplying a hashboard reading', async () => {
    query.mockResolvedValue(idle(sample));
    await mount();
    expect(screen.getByText('Control board 0.0°C')).toBeTruthy();
    expect(screen.getByText('Hashboard temperature unavailable')).toBeTruthy();
    expect(screen.getByText('No current hashboard temperature samples.')).toBeTruthy();

    act(() => unit('F'));
    expect(screen.getByText('Control board 32.0°F')).toBeTruthy();
  });

  it('shows explicit absence and recovers on the next XADC poll in the compact view', async () => {
    query.mockResolvedValueOnce(idle(absent)).mockResolvedValue(idle({ ...sample, temp_c: 65.334 }));
    await mount('compact');
    expect(screen.getByText('Control board temperature unavailable')).toBeTruthy();
    await advance(2000);
    expect(query).toHaveBeenCalledTimes(2);
    expect(screen.getByText('Control board 65.3°C')).toBeTruthy();
  });

  it('withdraws the displayed value at its deadline while a refresh is pending', async () => {
    query.mockResolvedValueOnce(idle({ ...sample, age_ms: 3500 }))
      .mockImplementation(() => new Promise(() => {
        // Keep the next response pending while the previous reading expires.
      }));
    await mount();
    await advance(2000);
    expect(query).toHaveBeenCalledTimes(2);
    await advance(499);
    expect(screen.getByText('Control board 0.0°C')).toBeTruthy();
    await advance(1);
    expect(screen.queryByText('Control board 0.0°C')).toBeNull();
    expect(screen.getByText('Control board temperature unavailable')).toBeTruthy();
  });

  it('accounts for elapsed request time in the sample budget', async () => {
    query.mockImplementation(() => new Promise(resolve => {
      setTimeout(() => resolve(idle({ ...sample, age_ms: 5990 })), 20);
    }));
    await mount();
    await advance(20);
    expect(screen.queryByText('Control board 0.0°C')).toBeNull();
    expect(screen.getByText('Control board temperature unavailable')).toBeTruthy();
  });

  it.each([
    { ...sample, temp_c: Number.NaN },
    { ...sample, temp_c: Number.POSITIVE_INFINITY },
    { ...sample, age_ms: -1 },
    { ...sample, age_ms: 6001 },
    { ...sample, age_ms: null },
  ])('withholds an invalid temperature or age (%j)', async invalid => {
    query.mockResolvedValue(idle(invalid));
    await mount();
    expect(screen.getByText('Control board temperature unavailable')).toBeTruthy();
  });

  it('retains the 30-second refresh for older responses with no XADC channel', async () => {
    query.mockResolvedValue(idle());
    await mount();
    expect(screen.queryByText(/Control board/)).toBeNull();
    await advance(29999);
    expect(query).toHaveBeenCalledTimes(1);
    await advance(1);
    expect(query).toHaveBeenCalledTimes(2);
  });
});
