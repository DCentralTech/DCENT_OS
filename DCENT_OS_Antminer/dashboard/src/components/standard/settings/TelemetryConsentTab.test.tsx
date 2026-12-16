// @vitest-environment jsdom
//
// W9-D2 G7 — TelemetryConsentTab tests. Pins the consent-shaped UX
// laws: the pane renders the LIVE device state from the read-only
// consent route, only ever SENDS the strict-parse shape the device's
// consent parser accepts (enabled / classes ⊆ the four enableable /
// health_tier / transmit:{enabled}), surfaces a device refusal
// verbatim (never as success), and treats a 404 consent route as
// "image predates the feature".

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
  getConsent: vi.fn(),
  updateConfig: vi.fn(),
  addAlert: vi.fn(),
}));
vi.mock('../../../api/client', () => ({ api: {
  getTelemetryConsent: mocks.getConsent,
  updateConfig: mocks.updateConfig,
} }));
vi.mock('../../../store/miner', () => ({ useMinerStore: (selector: (state: unknown) => unknown) => selector({
  addAlert: mocks.addAlert,
}) }));
vi.mock('../../../i18n/i18n', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../i18n/i18n')>();
  return { ...actual, useTranslation: () => ({ t: (key: string, fallback?: string) => fallback ?? key, locale: 'en', setLocale: () => undefined }) };
});

import { TelemetryConsentTab } from './TelemetryConsentTab';

const DEFAULT_OFF = {
  profile: 'qualification',
  schema: 1,
  collect_enabled: false,
  classes: [],
  health_tier: 0,
  transmit_enabled: false,
  route_exposed: false,
  error: '',
  spool_root: '/data/dcent/telemetry-receipts',
  device_receipt_pubkey: 'a'.repeat(64),
  warning: '',
};

const CONSENTED = {
  ...DEFAULT_OFF,
  collect_enabled: true,
  classes: ['boot_witness', 'mining_health'],
  transmit_enabled: true,
  route_exposed: true,
};

beforeEach(() => {
  mocks.getConsent.mockReset().mockResolvedValue({ ...DEFAULT_OFF });
  mocks.updateConfig.mockReset().mockResolvedValue({ status: 'ok', message: 'updated' });
  mocks.addAlert.mockReset();
});
afterEach(() => {
  cleanup();
  localStorage.clear();
});

describe('TelemetryConsentTab', () => {
  it('renders the live device state from the consent route', async () => {
    render(<TelemetryConsentTab />);
    // The consent form rendering proves the state loaded; the default
    // state renders OFF for collect, transmit, and route-exposed.
    expect(await screen.findByLabelText('receipts.collectLabel')).toBeTruthy();
    expect(screen.getAllByText('receipts.off').length).toBe(3);
    expect(screen.queryByText('receipts.on')).toBeNull();
    expect(screen.getByText('/data/dcent/telemetry-receipts')).toBeTruthy();
    expect(screen.getByText('a'.repeat(64))).toBeTruthy();
    expect(mocks.getConsent).toHaveBeenCalledTimes(1);
  });

  it('treats a 404 consent route as feature-absent, with no consent form', async () => {
    mocks.getConsent.mockRejectedValue(Object.assign(new Error('not found'), { status: 404 }));
    render(<TelemetryConsentTab />);
    expect(await screen.findByText('receipts.featureAbsent')).toBeTruthy();
    expect(screen.queryByText('receipts.collectLabel')).toBeNull();
    expect(mocks.updateConfig).not.toHaveBeenCalled();
  });

  it('apply sends ONLY the strict-parse shape the device accepts', async () => {
    render(<TelemetryConsentTab />);
    // Step 1: enable collect (boot_witness is seeded from the draft).
    fireEvent.click(await screen.findByLabelText('receipts.collectLabel'));
    // Add the fault class; set tier 2.
    fireEvent.click(screen.getByLabelText('receipts.class.fault'));
    fireEvent.change(screen.getByLabelText('receipts.tier'), { target: { value: '2' } });
    // Step 2: transmit-consent as its own control.
    fireEvent.click(screen.getByLabelText('receipts.transmitLabel'));
    fireEvent.click(screen.getByRole('button', { name: 'receipts.apply' }));

    await waitFor(() => expect(mocks.updateConfig).toHaveBeenCalledTimes(1));
    expect(mocks.updateConfig).toHaveBeenCalledWith({
      telemetry: {
        qualification: {
          enabled: true,
          classes: ['boot_witness', 'fault'],
          health_tier: 2,
          transmit: { enabled: true },
        },
      },
    });
    // Live state is re-read after the write (never trust the draft).
    await waitFor(() => expect(mocks.getConsent.mock.calls.length).toBeGreaterThanOrEqual(2));
  });

  it('disable-all posts enabled=false with an empty classes list', async () => {
    mocks.getConsent.mockResolvedValue({ ...CONSENTED });
    render(<TelemetryConsentTab />);
    fireEvent.click(await screen.findByRole('button', { name: 'receipts.disableAll' }));
    await waitFor(() => expect(mocks.updateConfig).toHaveBeenCalledTimes(1));
    expect(mocks.updateConfig).toHaveBeenCalledWith({
      telemetry: {
        qualification: {
          enabled: false,
          classes: [],
          health_tier: 0,
          // transmit absent = OFF per the strict parser's default.
        },
      },
    });
  });

  it('surfaces a device refusal verbatim and never reports success', async () => {
    const refusal = 'Disallowed config keys: telemetry. Allowed: general, pool, mining';
    mocks.updateConfig.mockRejectedValue(new Error(refusal));
    render(<TelemetryConsentTab />);
    fireEvent.click(await screen.findByLabelText('receipts.collectLabel'));
    fireEvent.click(screen.getByRole('button', { name: 'receipts.apply' }));

    expect(await screen.findByText(`receipts.applyFailed ${refusal}`)).toBeTruthy();
    expect(mocks.addAlert).toHaveBeenCalledWith('warning', expect.stringContaining(refusal));
    // No success status was ever shown.
    expect(screen.queryByText('receipts.applied')).toBeNull();
  });

  it('blocks apply when collect is enabled with zero classes (strict-parse refusal shape)', async () => {
    render(<TelemetryConsentTab />);
    fireEvent.click(await screen.findByLabelText('receipts.collectLabel'));
    // Unseed the draft's default class — enabled with no classes.
    fireEvent.click(screen.getByLabelText('receipts.class.boot_witness'));
    const apply = screen.getByRole('button', { name: 'receipts.apply' }) as HTMLButtonElement;
    expect(apply.disabled).toBe(true);
    expect(mocks.updateConfig).not.toHaveBeenCalled();
  });

  it('renders the reserved class as permanently disabled and never sends it', async () => {
    render(<TelemetryConsentTab />);
    const reserved = (await screen.findByLabelText(
      'receipts.class.tuning_convergence (receipts.reservedClass)',
    )) as HTMLInputElement;
    expect(reserved.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('receipts.collectLabel'));
    fireEvent.click(screen.getByRole('button', { name: 'receipts.apply' }));
    await waitFor(() => expect(mocks.updateConfig).toHaveBeenCalledTimes(1));
    const sent = mocks.updateConfig.mock.calls[0][0] as { telemetry: { qualification: { classes: string[] } } };
    expect(sent.telemetry.qualification.classes).toEqual(['boot_witness']);
  });

  it('shows the device-reported strict-parse error and transmit-without-collect warning', async () => {
    mocks.getConsent.mockResolvedValue({
      ...DEFAULT_OFF,
      transmit_enabled: true,
      error: 'unknown telemetry.qualification key "typo"',
      warning: 'transmit-consent is set but collect-consent is OFF — the receipts route stays inert',
    });
    render(<TelemetryConsentTab />);
    expect(await screen.findByText(/unknown telemetry\.qualification key "typo"/)).toBeTruthy();
    expect(screen.getByText(/receipts route stays inert/)).toBeTruthy();
  });
});
