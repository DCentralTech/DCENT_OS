// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { SetupWizard } from './SetupWizard';
import { useMinerStore } from '../../store/miner';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  localStorage.clear();
  useMinerStore.setState({ toasts: [] });
});

it('wizard_displays_idle_completion_on_normal_and_skip_paths', async () => {
  const message = 'Setup complete. This unit is waiting for circuit commissioning.';
  vi.stubGlobal('fetch', vi.fn(async (path: string) => {
    const payload = path === '/api/setup/complete'
      ? { status: 'ok', persisted: true, mining_enabled: false, message }
      : { status: 'ok', persisted: true };
    return new Response(JSON.stringify(payload), { headers: { 'Content-Type': 'application/json' } });
  }));

  localStorage.setItem('dcentos-wizard-state', JSON.stringify({
    currentStepId: 'review', safetyConfirmed: true, mode: 'standard',
  }));
  const normal = render(<SetupWizard onComplete={vi.fn()} setupStatus={null} />);
  fireEvent.click(screen.getByRole('button', { name: 'Save idle setup' }));
  expect(await screen.findByText(message)).toBeTruthy();
  normal.unmount();

  localStorage.clear();
  const done = vi.fn();
  render(<SetupWizard onComplete={done} setupStatus={null} />);
  fireEvent.click(screen.getByRole('button', { name: /skip.*know what/i }));
  fireEvent.click(screen.getByRole('button', { name: 'Skip — open dashboard' }));
  await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
  expect(useMinerStore.getState().toasts.some(toast => toast.message === message)).toBe(true);
});

it('requires an explicit bare-APW3 confirmation and preserves the saved voltage', async () => {
  const put = vi.fn();
  const actions: string[] = [];
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/config/psu-override') {
      actions.push('save');
      put(JSON.parse(String(init?.body)));
    }
    if (path === '/api/action/restart') {
      actions.push('validate');
      return new Response(JSON.stringify({ status: 'activation_requested' }),
        { headers: { 'Content-Type': 'application/json' } });
    }
    return new Response(JSON.stringify({ status: 'ok', persisted: true, variant_surfaces_agree: true }),
      { headers: { 'Content-Type': 'application/json' } });
  }));
  const status = { needs_setup: true,
    psu_confirmation: { action: 'confirm_bare_apw3_no_peer', model: 'APW3', voltage_v: 12.0 } };
  render(<SetupWizard onComplete={vi.fn()} setupStatus={status as React.ComponentProps<typeof SetupWizard>['setupStatus']} />);
  expect(put).not.toHaveBeenCalled();
  expect(actions).toEqual([]);
  fireEvent.click(screen.getByRole('button', { name: 'Confirm bare APW3 with no SMBus peer' }));
  expect(await screen.findByText(/PSU declaration saved/)).toBeTruthy();
  expect(screen.getByText(/checking your pool and startup settings/)).toBeTruthy();
  expect(put.mock.calls).toEqual([[{ enabled: true, model: 'APW3', voltage_v: 12.0, psu_hardware_variant: 'bare-apw3' }]]);
  expect(actions).toEqual(['save', 'validate']);
});
