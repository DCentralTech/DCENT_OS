// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ get: vi.fn(), update: vi.fn() }));
vi.mock('../../../api/client', () => ({ api: {
  getConfig: mocks.get, updateConfig: mocks.update,
  getNetworkInfo: async () => ({ hostname: 'fixture-miner' }),
} }));
vi.mock('../NotificationSettings', () => ({ NotificationSettings: () => null }));
vi.mock('../../../store/miner', () => ({ useMinerStore: (selector: (state: unknown) => unknown) => selector({
  systemInfo: null, settings: { soundAlerts: false, browserNotifications: false },
  updateSettings: () => {}, addAlert: () => {},
}) }));
vi.mock('../../../i18n/i18n', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../i18n/i18n')>();
  return { ...actual, useTranslation: () => ({ t: (key: string, fallback?: string) => fallback ?? key, locale: 'en', setLocale: () => undefined }) };
});

import { FleetControllerSettings } from './FleetControllerSettings';
import { NetworkTab } from './NetworkTab';
import { getFleetControllerBase } from '../../../api/fleetController';

beforeEach(() => {
  localStorage.clear();
  mocks.get.mockReset().mockResolvedValue({ api: { cgminer_port: 4028, cgminer_bind_lan: false, cgminer_lan_writes: false } });
  mocks.update.mockReset().mockResolvedValue({ status: 'ok' });
});
afterEach(() => {
  cleanup();
  localStorage.clear();
});

describe('Fleet controller settings', () => {
  it('is reachable from the actual Network settings tab', async () => {
    render(<NetworkTab />);
    expect(await screen.findByLabelText('Controller base URL')).toBeTruthy();
  });

  it('defaults to this-device-only and saves a configured controller base', async () => {
    render(<FleetControllerSettings />);
    expect(screen.getByText('Current: this device only (no controller configured).')).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Controller base URL'), { target: { value: 'http://127.0.0.1:8085/' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save controller URL' }));

    expect(await screen.findByTestId('fleet-controller-saved')).toBeTruthy();
    expect(getFleetControllerBase()).toBe('http://127.0.0.1:8085');
    expect(screen.getByText('Current: http://127.0.0.1:8085')).toBeTruthy();
  });

  it('clearing the field returns the fleet page to this device only', async () => {
    localStorage.setItem('dcentos-fleet-controller-base', 'http://127.0.0.1:8085');
    render(<FleetControllerSettings />);
    expect((screen.getByLabelText('Controller base URL') as HTMLInputElement).value).toBe('http://127.0.0.1:8085');

    fireEvent.change(screen.getByLabelText('Controller base URL'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save controller URL' }));

    expect(await screen.findByText('Saved. The Fleet page is back to this device only.')).toBeTruthy();
    expect(getFleetControllerBase()).toBe('');
  });

  it('refuses an invalid URL without persisting it', async () => {
    render(<FleetControllerSettings />);
    fireEvent.change(screen.getByLabelText('Controller base URL'), { target: { value: 'not a url' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save controller URL' }));

    expect(await screen.findByTestId('fleet-controller-error')).toBeTruthy();
    expect(getFleetControllerBase()).toBe('');
  });
});
