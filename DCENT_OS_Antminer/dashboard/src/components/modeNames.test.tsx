// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { StatusResponse } from '../api/types';

vi.mock('./basic/BasicDashboard', () => ({ BasicDashboard: () => <main>Thermostat</main> }));
vi.mock('./standard/StandardDashboard', () => ({ StandardDashboard: () => <main>Telemetry</main> }));
vi.mock('./advanced/AdvancedDashboard', () => ({ AdvancedDashboard: () => <main>Tools</main> }));

const modes = [
  ['heater', 'Heating', 'Heat first, sats second'],
  ['standard', 'Standard', 'Maximize hashrate and efficiency'],
  ['hacker', 'Advanced', 'Build, break and fix miners'],
] as const;

const coveredStatus = {
  mode: 'heater',
  mining_capable: true,
  mining_operation: { consent: 'covered', interlock: 'clear' },
} as StatusResponse;

beforeEach(() => {
  vi.resetModules();
  localStorage.clear();
  sessionStorage.clear();
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({ persisted: true })));
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('modeNames_labels', async () => {
  const { ModePillSwitch } = await import('./common/ModePillSwitch');
  const { ModeSwitch } = await import('./common/ModeSwitch');
  const { ModeStep } = await import('./wizard/ModeStep');
  const { useMinerStore } = await import('../store/miner');
  useMinerStore.getState().setStatus(coveredStatus);
  const select = vi.fn();
  render(<>
    <ModePillSwitch />
    <ModeSwitch currentMode="standard" onSelect={select} />
    <ModeStep value="standard" onChange={select} />
  </>);
  const pills = within(screen.getByRole('group', { name: 'Dashboard mode switcher' }));
  expect(pills.getAllByRole('button').map(button => button.textContent)).toEqual(['Heating', 'Standard', 'Advanced']);
  const settings = within(screen.getByRole('group', { name: 'Operating mode' }));
  const wizard = within(screen.getByRole('radiogroup', { name: 'Operating mode' }));
  for (const [id, title, subtitle] of modes) {
    const pill = pills.getByRole('button', { name: title });
    expect(pill.title).toBe(`${title}: ${subtitle}`);
    expect(pill.getAttribute('aria-pressed')).toBe(String(id === 'standard'));
    const tile = settings.getByText(title).closest('button')!;
    expect(tile.dataset.mode).toBe(id);
    expect(tile.getAttribute('aria-pressed')).toBe(String(id === 'standard'));
    expect(within(tile).getByText(subtitle)).toBeTruthy();
    const radio = wizard.getByRole('radio', { name: new RegExp(title) });
    expect(within(radio).getByText(title, { exact: true })).toBeTruthy();
    expect(radio.getAttribute('aria-checked')).toBe(String(id === 'standard'));
    expect(within(radio).getByText(subtitle)).toBeTruthy();
    fireEvent.click(radio);
    expect(select).toHaveBeenLastCalledWith(id);
  }
});

it('modeNames_persisted_settings', async () => {
  localStorage.setItem('dcentos-settings', JSON.stringify({
    mode: 'home', currency: 'CAD', minerName: 'Workshop', password: null, apiToken: null,
  }));
  localStorage.setItem('dcentos-nav-heater', 'heater-history');
  localStorage.setItem('dcentos-current-page', 'dashboard');
  const { useMinerStore } = await import('../store/miner');
  useMinerStore.getState().setStatus(coveredStatus);
  const { AppShell } = await import('./AppShell');
  const view = render(<AppShell />);
  expect((await screen.findByRole('main')).textContent).toBe('Thermostat');
  expect(useMinerStore.getState().navState.heater).toBe('heater-history');
  expect(JSON.parse(localStorage.getItem('dcentos-settings')!)).toEqual({
    mode: 'heater', currency: 'CAD', minerName: 'Workshop',
  });
  view.unmount();
  for (const [alias, id] of [
    ['heater', 'heater'], ['standard', 'standard'], ['hacker', 'hacker'],
    ['Space Heater', 'heater'], ['Heating', 'heater'], ['Mining', 'standard'],
    ['Hacker', 'hacker'], [' Advanced ', 'hacker'], ['unsupported', 'standard'],
  ]) {
    localStorage.setItem('dcentos-settings', JSON.stringify({ mode: alias }));
    vi.resetModules();
    const { useMinerStore: restored } = await import('../store/miner');
    expect(restored.getState().mode).toBe(id);
    expect(JSON.parse(localStorage.getItem('dcentos-settings')!).mode).toBe(id);
  }
  const write = vi.spyOn(Storage.prototype, 'setItem');
  vi.resetModules();
  await import('../store/miner');
  expect(write.mock.calls.filter(([key]) => key === 'dcentos-settings')).toEqual([]);
  localStorage.setItem('dcentos-settings', '{');
  vi.resetModules();
  const { useMinerStore: corrupt } = await import('../store/miner');
  expect(corrupt.getState().mode).toBe('standard');
  localStorage.setItem('dcentos-settings', JSON.stringify({ mode: 'Heating', currency: 'CAD' }));
  write.mockImplementationOnce(() => { throw new DOMException('Storage full', 'QuotaExceededError'); });
  vi.resetModules();
  const { useMinerStore: full } = await import('../store/miner');
  expect(full.getState().mode).toBe('heater');
  expect(full.getState().settings.currency).toBe('CAD');
  expect(fetch).not.toHaveBeenCalled();
});

it('modeNames_wizard_resume', async () => {
  localStorage.setItem('dcentos-wizard-state', JSON.stringify({
    mode: 'heater', setupPath: 'quick', currentStepId: 'review', safetyConfirmed: true,
  }));
  const { useMinerStore } = await import('../store/miner');
  useMinerStore.getState().setStatus(coveredStatus);
  const { SetupWizard } = await import('./wizard/SetupWizard');
  const view = render(<SetupWizard setupStatus={null} onComplete={vi.fn()} />);
  const review = await screen.findByRole('button', { name: 'Edit Mode' });
  expect(within(review).getByText('Heating', { exact: true })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Save idle setup' }));
  expect(await screen.findByText('Mode: Heating')).toBeTruthy();
  expect(vi.mocked(fetch).mock.calls
    .filter(([url]) => url === '/api/setup/step4-mode')
    .map(([, init]) => JSON.parse(String(init?.body)))).toEqual([{ mode: 'home' }]);

  view.unmount();
  localStorage.setItem('dcentos-wizard-state', JSON.stringify({
    mode: 'Space Heater', setupPath: 'guided', currentStepId: 'mode',
  }));
  render(<SetupWizard setupStatus={null} onComplete={vi.fn()} />);
  const selected = await screen.findByRole('radio', { name: /Heating/ });
  expect(selected.getAttribute('aria-checked')).toBe('true');
  expect(JSON.parse(localStorage.getItem('dcentos-wizard-state')!).mode).toBe('heater');
});
