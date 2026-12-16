/** @vitest-environment jsdom */

// P5 (wave 9) — PSU temperature row on the Thermals page PSU panel. Pins the
// honesty contract: a genuine sample renders as a temperature; an absent
// sample renders "Not readable on this platform" plus the absent-not-zero
// note, and never a fabricated 0 °C.

import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { useMinerStore } from '../../store/miner';
import { TempFansPage } from './TempFansPage';

const mockApi = vi.hoisted(() => ({
  getThermalPowerPosture: vi.fn(),
}));

vi.mock('../../api/client', () => mockApi);

vi.mock('../../i18n/i18n', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../i18n/i18n')>();
  return { ...actual, useTranslation: () => ({ t: (key: string, fallback?: string) => fallback ?? key }) };
});

function baseStatus(psu_temps?: { sensor: string; temp_c: number; source?: string }[]) {
  return {
    hashrate_ghs: 0,
    hashrate_5s_ghs: 0,
    accepted: 0,
    rejected: 0,
    uptime_s: 1,
    firmware_version: 'test',
    mode: 'standard',
    chains: [],
    ...(psu_temps ? { psu_temps } : {}),
    fans: { pwm: 0, rpm: 0, per_fan: [] },
    pool: {} as never,
  } as never;
}

afterEach(() => {
  cleanup();
  localStorage.clear();
});

beforeEach(() => {
  vi.clearAllMocks();
  mockApi.getThermalPowerPosture.mockResolvedValue(null);
  useMinerStore.setState({
    status: null,
    systemInfo: null,
    stats: null,
    heaterStatus: null,
    logEntries: [],
  });
});

describe('TempFansPage PSU temperature row (P5)', () => {
  it('shows the max PSU temperature when the daemon reports genuine samples', () => {
    useMinerStore.setState({
      status: baseStatus([
        { sensor: '1', temp_c: 38.5, source: 'psu_register_model' },
        { sensor: '2', temp_c: 41.25, source: 'psu_register_model' },
      ]),
    });
    render(<TempFansPage />);

    const panel = screen.getByTestId('psu-panel');
    const label = within(panel).getByText('PSU Temperature');
    const cell = label.parentElement as HTMLElement;
    expect(cell.textContent).toContain('41.3');
    expect(cell.textContent).toContain('2×');
    // The absent-note must not fire when a real reading exists.
    expect(screen.queryByTestId('psu-temp-note')).toBeNull();
  });

  it('renders a single-sensor reading without the multiplier', () => {
    useMinerStore.setState({
      status: baseStatus([{ sensor: '1', temp_c: 40.0 }]),
    });
    render(<TempFansPage />);

    const cell = (within(screen.getByTestId('psu-panel')).getByText('PSU Temperature')
      .parentElement) as HTMLElement;
    expect(cell.textContent).toContain('40.0');
    expect(cell.textContent).not.toContain('×');
  });

  it('says "not readable" (not zero) when no PSU temperature sample exists', () => {
    useMinerStore.setState({ status: baseStatus() });
    render(<TempFansPage />);

    const cell = (within(screen.getByTestId('psu-panel')).getByText('PSU Temperature')
      .parentElement) as HTMLElement;
    expect(cell.textContent).toContain('Not readable on this platform');
    expect(cell.textContent).not.toContain('0.0');

    // The absent-not-zero honesty note is visible.
    const note = screen.getByTestId('psu-temp-note');
    expect(note.textContent).toContain('Absent means not readable, not zero');
  });
});
