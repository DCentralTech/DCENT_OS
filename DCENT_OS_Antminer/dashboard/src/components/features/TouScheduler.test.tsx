// @vitest-environment jsdom
//
// WP-38 / FU-6: Rendered TOU schedule editor verification.
// Pins saved non-default grid round-trip, fixed UTC offset preservation,
// discontinuous daemon watt-cap domain (0 or integer 200..=1800 W), and
// read-failure / unsupported-grid guards.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { TouPowerSchedule } from '../../api/feature-types';

const getTouSchedule = vi.fn();
const saveTouSchedule = vi.fn();
const addAlert = vi.fn();

vi.mock('../../api/client', () => {
  const api = {
    getTouSchedule: (...args: unknown[]) => getTouSchedule(...args),
    saveTouSchedule: (...args: unknown[]) => saveTouSchedule(...args),
  };
  return { api, default: api };
});

vi.mock('../../store/miner', () => ({
  useMinerStore: (selector: (s: { addAlert: typeof addAlert; stats?: unknown }) => unknown) =>
    selector({ addAlert, stats: undefined }),
}));

vi.mock('../../i18n/i18n', () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock('../common/Tooltip', () => ({
  InfoDot: () => null,
}));

import { TouScheduler, isValidTouCap } from './TouScheduler';

function buildSavedNonDefaultSchedule(): TouPowerSchedule {
  const slots = [];
  for (let day = 0; day < 7; day++) {
    if (day === 0) {
      slots.push({
        day,
        label: 'mid-peak',
        start_hour: 0,
        end_hour: 24,
        target_watts: 950,
        rate_per_kwh: 0.12,
      });
    } else {
      slots.push(
        {
          day,
          label: 'off-peak',
          start_hour: 0,
          end_hour: 12,
          target_watts: 0,
          rate_per_kwh: 0.05,
        },
        {
          day,
          label: 'on-peak',
          start_hour: 12,
          end_hour: 24,
          target_watts: 450,
          rate_per_kwh: 0.24,
        },
      );
    }
  }
  return {
    enabled: true,
    slots,
    timezone_offset_minutes: -300,
    ramp_duration_s: 90,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  saveTouSchedule.mockResolvedValue({ status: 'ok', persisted: true, message: 'TOU schedule saved.' });
});

afterEach(() => cleanup());

describe('TouScheduler (WP-38 / FU-6)', () => {
  it('round trips a saved schedule and enforces the watt cap domain', async () => {
    const saved = buildSavedNonDefaultSchedule();
    getTouSchedule.mockResolvedValue(saved);

    render(<TouScheduler />);

    // First observable assertion: non-default saved schedule loads (not default template).
    await waitFor(() => expect(getTouSchedule).toHaveBeenCalledTimes(1));
    const onPeakCap = (await screen.findByLabelText('on-peak power cap')) as HTMLInputElement;
    const midPeakCap = screen.getByLabelText('mid-peak power cap') as HTMLInputElement;
    const offPeakCap = screen.getByLabelText('off-peak power cap') as HTMLInputElement;
    expect(onPeakCap.value).toBe('450');
    expect(midPeakCap.value).toBe('950');
    expect(offPeakCap.value).toBe('0');
    expect(screen.getByText(/UTC-05:00 \(-300 minutes\)/)).toBeTruthy();

    const saveBtn = screen.getByRole('button', { name: 'common.save' }) as HTMLButtonElement;

    // Invalid caps: 1, 199, 1801, fractional 250.5 show error and block save.
    for (const invalid of ['1', '199', '1801', '250.5']) {
      fireEvent.change(onPeakCap, { target: { value: invalid } });
      expect(onPeakCap.getAttribute('aria-invalid')).toBe('true');
      expect(screen.getAllByRole('alert').length).toBeGreaterThan(0);
      expect(saveBtn.disabled).toBe(true);
      fireEvent.click(saveBtn);
      expect(saveTouSchedule).not.toHaveBeenCalled();
    }

    // Valid boundaries: 0, 200, and 1800 clear errors and submit exact UTC offset/ramp/slots.
    for (const valid of [200, 1800, 0]) {
      fireEvent.change(onPeakCap, { target: { value: String(valid) } });
      expect(onPeakCap.getAttribute('aria-invalid')).toBe('false');
      expect(saveBtn.disabled).toBe(false);
      fireEvent.click(saveBtn);
      await waitFor(() => expect(saveTouSchedule).toHaveBeenCalled());
      const payload = saveTouSchedule.mock.calls.at(-1)?.[0] as TouPowerSchedule;
      expect(payload.enabled).toBe(true);
      expect(payload.timezone_offset_minutes).toBe(-300);
      expect(payload.ramp_duration_s).toBe(90);
      const onPeakSlot = payload.slots.find(s => s.day === 1 && s.label === 'on-peak');
      expect(onPeakSlot?.target_watts).toBe(valid);
      expect(onPeakSlot?.rate_per_kwh).toBe(0.24);
    }
  });

  it('prevents saving on failed read or unsupported schedule representation', async () => {
    getTouSchedule.mockRejectedValueOnce(new Error('network error'));
    const { unmount } = render(<TouScheduler />);
    expect(await screen.findByText(/Could not read the saved TOU schedule/i)).toBeTruthy();
    const saveBtn = screen.getByRole('button', { name: 'common.save' }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(true);
    fireEvent.click(saveBtn);
    expect(saveTouSchedule).not.toHaveBeenCalled();
    unmount();

    // Unsupported conflicting rates for the same tier label cannot overwrite saved schedule.
    getTouSchedule.mockResolvedValueOnce({
      enabled: true,
      timezone_offset_minutes: 0,
      ramp_duration_s: 60,
      slots: [
        { day: 1, label: 'on-peak', start_hour: 8, end_hour: 12, target_watts: 400, rate_per_kwh: 0.2 },
        { day: 1, label: 'on-peak', start_hour: 12, end_hour: 16, target_watts: 600, rate_per_kwh: 0.2 },
      ],
    });
    render(<TouScheduler />);
    expect(
      await screen.findByText(/The saved schedule uses rates or caps this editor cannot represent/i)
    ).toBeTruthy();
    expect((screen.getByRole('button', { name: 'common.save' }) as HTMLButtonElement).disabled).toBe(true);
    expect(saveTouSchedule).not.toHaveBeenCalled();
  });

  it('pins pure cap domain predicate against daemon boundaries', () => {
    expect(isValidTouCap(0)).toBe(true);
    expect(isValidTouCap(200)).toBe(true);
    expect(isValidTouCap(1800)).toBe(true);
    expect(isValidTouCap(1)).toBe(false);
    expect(isValidTouCap(199)).toBe(false);
    expect(isValidTouCap(1801)).toBe(false);
    expect(isValidTouCap(250.5)).toBe(false);
    expect(isValidTouCap(-10)).toBe(false);
    expect(isValidTouCap(Number.NaN)).toBe(false);
  });
});
