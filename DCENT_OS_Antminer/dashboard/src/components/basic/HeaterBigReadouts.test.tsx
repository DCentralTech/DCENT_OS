// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';

import type { HeaterStatusResponse } from '../../api/types';
import { useMinerStore } from '../../store/miner';
import { HeaterBigReadouts } from './HeaterBigReadouts';

const initial = useMinerStore.getState();

afterEach(() => {
  cleanup();
  useMinerStore.setState(initial, true);
});

it('uses the same heat source for kW and BTU/h, configured currency and tach-backed noise', () => {
  const fallback = { wall_watts: 1000, btu_h: 3412, live_power_available: false, noise_db: 42 };
  const settings = { ...initial.settings, currency: 'EUR', electricityRate: 0.20 };
  useMinerStore.setState({
    settings,
    heaterStatus: fallback as HeaterStatusResponse,
    stats: { power: { source: 'pmbus', wall_watts: 1500 } } as typeof initial.stats,
  });
  render(<HeaterBigReadouts />);
  expect(screen.getByText(/kW thermal/).textContent).toBe('≈ 1.5 kW thermal');
  expect(screen.getByText('Heat output').nextElementSibling?.textContent).toBe(
    (5118).toLocaleString() + ' BTU/h',
  );
  const cost = (7.2).toLocaleString(undefined, { style: 'currency', currency: 'EUR' });
  expect(screen.getByText(/kWh\/day/).textContent).toBe(`36.0 kWh/day · ${cost} · PMBus measured power`);
  expect(screen.getByText('Noise').nextElementSibling?.textContent).toBe('—');
  expect(screen.getByText(/until fan RPM/)).toBeTruthy();

  act(() => useMinerStore.setState({
    settings: { ...settings, currency: 'invalid' },
    stats: { power: { source_detail: 'live_runtime_model', wall_watts: 1500 } } as typeof initial.stats,
  }));
  expect(screen.getByText(/kWh\/day/).textContent).toContain('Live modeled wall estimate');
  expect(screen.getByText(/kWh\/day/).textContent).toContain('Cost unavailable');

  act(() => useMinerStore.setState({
    stats: null,
    heaterStatus: { ...fallback, noise_source: 'tach_estimate' } as HeaterStatusResponse,
  }));
  expect(screen.getByText('Heat output estimate').nextElementSibling?.textContent).toBe(
    (3412).toLocaleString() + ' BTU/h est.',
  );
  expect(screen.getByText(/kW thermal/).textContent).toBe('≈ 1.0 kW thermal estimate');
  expect(screen.queryByText(/kWh\/day/)).toBeNull();
  expect(screen.getByText('Noise').nextElementSibling?.textContent).toBe('42 dB');
  expect(screen.getByText(/RPM-based estimate/)).toBeTruthy();

  act(() => useMinerStore.setState({
    heaterStatus: { ...fallback, wall_watts: 0, btu_h: 5118 } as HeaterStatusResponse,
  }));
  expect(screen.getByText('Heat output estimate').nextElementSibling?.textContent).toBe(
    (5118).toLocaleString() + ' BTU/h est.',
  );
  expect(screen.getByText(/kW thermal/).textContent).toBe('≈ 1.5 kW thermal estimate');

  act(() => useMinerStore.setState({ heaterStatus: null, status: null }));
  expect(screen.getByText('Heat output estimate').nextElementSibling?.textContent).toMatch(/^—/);
  expect(screen.getByText('Live wall power').nextElementSibling?.textContent).toMatch(/^—/);
  expect(screen.getByText('Noise').nextElementSibling?.textContent).toBe('—');
});
