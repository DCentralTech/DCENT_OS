// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { HeaterStatusResponse } from '../../api/types';
import { HeaterSensorSource } from './HeaterSensorSource';

const state = vi.hoisted(() => ({
  status: null,
  heaterStatus: {} as Partial<HeaterStatusResponse>,
  settings: { temperatureUnit: 'C' },
  addToast: vi.fn(),
  setRoomTarget: vi.fn(),
}));

vi.mock('../../store/miner', () => ({
  useMinerStore: Object.assign((select: (value: typeof state) => unknown) => select(state), { setState: vi.fn() }),
}));
vi.mock('../../api/client', () => ({ api: { setRoomTarget: state.setRoomTarget } }));

afterEach(() => {
  cleanup();
  localStorage.clear();
  state.settings.temperatureUnit = 'C';
  state.setRoomTarget.mockReset();
});

it('shows the age of a genuine zero-degree XPack reading', () => {
  state.heaterStatus = { room_temp_c: 0, room_temp_source: 'bridge', room_temp_age_ms: 4500 };
  render(<HeaterSensorSource />);
  fireEvent.click(screen.getByRole('button', { name: 'XPack' }));
  expect(screen.getByText('0.0')).toBeTruthy();
  expect(screen.getByText('XPack · external probe · 4s old')).toBeTruthy();
});

it('labels a manual input under its own display source', () => {
  state.heaterStatus = { room_temp_c: 22.5, room_temp_source: 'manual' };
  render(<HeaterSensorSource />);
  fireEvent.click(screen.getByRole('button', { name: /XPack/ }));
  expect(screen.getByText('XPack · no recent reading')).toBeTruthy();
  expect(screen.queryByText('22.5')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Room input' }));
  expect(screen.getByText('22.5')).toBeTruthy();
  expect(screen.getByText('Room input · manual reading')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Record' })).toBeTruthy();
});

it('keeps the thermostat hidden on unsupported runtimes', () => {
  state.heaterStatus = { room_thermostat: null };
  render(<HeaterSensorSource />);
  expect(screen.queryByLabelText('Room setpoint')).toBeNull();
});

it('sends a Fahrenheit draft as Celsius and shows another sleep policy', async () => {
  state.settings.temperatureUnit = 'F';
  state.heaterStatus = {
    room_thermostat: { target_millicelsius: 21_000, state: 'heat_requested' },
    room_heat_holds: ['off_grid'],
  };
  state.setRoomTarget.mockResolvedValue({ room_thermostat: { target_millicelsius: 22_000, state: 'waiting_for_sensor' } });
  render(<HeaterSensorSource />);
  expect(screen.getByText(/Held asleep by another policy/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText('Room setpoint'), { target: { value: '71.6' } });
  fireEvent.click(screen.getByRole('button', { name: 'Set target' }));
  await waitFor(() => expect(state.setRoomTarget).toHaveBeenCalledWith({ mode: 'setpoint', target_c: 22 }));
  await waitFor(() => expect(screen.getByLabelText('Room setpoint')).toHaveProperty('value', ''));
  fireEvent.click(screen.getByRole('button', { name: 'Use watts' }));
  await waitFor(() => expect(state.setRoomTarget).toHaveBeenCalledWith({ mode: 'manual' }));
});
