// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { SetupStatusResponse, StatusResponse, SystemInfoResponse } from '../api/types';
import { api } from '../api/client';
import { useModeNavigation } from '../hooks/useModeNavigation';
import { useMinerStore } from '../store/miner';
import { AppShell } from './AppShell';
import { AdvancedDashboard } from './advanced/AdvancedDashboard';
import { ModeSwitch } from './common/ModeSwitch';
import { ModePillSwitch } from './common/ModePillSwitch';
import { SetupWizard } from './wizard/SetupWizard';

vi.mock('./basic/BasicDashboard', () => ({ BasicDashboard: () => <div>heater dashboard</div> }));
vi.mock('./standard/StandardDashboard', () => ({
  StandardDashboard: () => <button onClick={() => useMinerStore.getState().setCurrentPage('pools')}>Manage pools</button>,
}));
vi.mock('./advanced/Console', () => ({ Console: () => null }));
vi.mock('./advanced/StatusStrip', () => ({ StatusStrip: () => null }));
vi.mock('./common/CommandPalette', () => ({
  CommandPalette: ({ open, items }: { open: boolean; items: { id: string; category: string }[] }) =>
    open && <div>{items.filter(i => i.category === 'Mode').map(i => <span key={i.id}>{i.id}</span>)}</div>,
}));

const reason = 'this model does not hash in 0.11.0';
const initial = useMinerStore.getState();
const legacy = {
  mode: 'standard', chains: [], fans: { pwm: 0, rpm: 0 },
  pool: { status: 'mining' }, hashrate_ghs: 9000, accepted: 1,
} as StatusResponse;

const covered = { consent: 'covered', interlock: 'clear', pool_configured: true, hashing: false } as const;

function publish(bit?: boolean | string, mode: StatusResponse['mode'] = 'standard', operation: object | null = covered) {
  const status = { ...legacy, mode, mining_operation: operation, ...(bit !== undefined && { mining_capable: bit }) };
  act(() => useMinerStore.getState().setStatus(status as StatusResponse));
}

const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => Response.json({ persisted: true }));
const postedModes = () => fetchMock.mock.calls
  .filter(([url, init]) => url === '/api/setup/step4-mode' && init?.method === 'POST')
  .map(([, init]) => JSON.parse(String(init?.body)).mode);

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  useMinerStore.setState(initial, true);
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('mode_tiles_require_explicit_image_capability', async () => {
  useMinerStore.setState({ systemInfo: { platform_key: 'am1-s9', board: 'am1-s9' } as SystemInfoResponse });
  const select = vi.fn();
  const view = render(<>
    <ModeSwitch currentMode="heater" onSelect={select} />
    <ModeSwitch currentMode="heater" onSelect={select} compact />
    <ModePillSwitch />
  </>);
  const tiles = [...view.container.querySelectorAll<HTMLButtonElement>('button[data-mode="heater"]')];
  const pill = within(screen.getByRole('group', { name: 'Dashboard mode switcher' }));
  const heat = pill.getByRole('button', { name: 'Heating' }) as HTMLButtonElement;
  expect(tiles).toHaveLength(2);
  expect(screen.queryByText(reason)).toBeNull();
  for (const button of [...tiles, heat]) expect(button.disabled).toBe(true);
  for (const bit of [undefined, false, 'true']) {
    publish(bit);
    for (const button of [...tiles, heat]) {
      expect(button.disabled).toBe(true);
      expect(button.getAttribute('aria-pressed')).toBe('false');
      expect(document.getElementById(button.getAttribute('aria-describedby')!)?.textContent).toBe(reason);
      fireEvent.click(button);
    }
    expect(select).not.toHaveBeenCalled();
    expect(screen.getAllByText(reason)).toHaveLength(3);
    expect(view.container.querySelectorAll('button[data-mode="standard"]:enabled')).toHaveLength(2);
    expect(view.container.querySelectorAll('button[data-mode="hacker"]:enabled')).toHaveLength(2);
  }
  expect(fetchMock.mock.calls.some(([url]) => url === '/api/config')).toBe(false);
  fireEvent.click(view.container.querySelector('button[data-mode="standard"]')!);
  fireEvent.click(view.container.querySelector('button[data-mode="hacker"]')!);
  expect(select.mock.calls).toEqual([['standard'], ['hacker']]);
  select.mockClear();
  publish(true);
  for (const button of tiles) fireEvent.click(button);
  expect(select.mock.calls).toEqual([['heater'], ['heater']]);
  let finish!: () => void;
  const update = vi.spyOn(api, 'updateConfig').mockImplementationOnce(() =>
    new Promise(resolve => { finish = () => resolve({} as Awaited<ReturnType<typeof api.updateConfig>>); }));
  fireEvent.click(heat);
  expect(update).toHaveBeenCalledWith({ mode: { active: 'heater' } });
  expect(pill.getAllByRole('button').every(b => (b as HTMLButtonElement).disabled)).toBe(true);
  await act(async () => finish());
  expect(heat.disabled).toBe(false);
});

it('heating_requires_clear_interlocks_and_image_bound_consent', () => {
  const select = vi.fn();
  const view = render(<ModeSwitch currentMode="standard" onSelect={select} />);
  const heat = view.container.querySelector<HTMLButtonElement>('[data-mode="heater"]')!;
  for (const [op, text] of [
    [null, 'confirm its safety'],
    [{ ...covered, consent: true }, 'confirm its safety'],
    [{ ...covered, consent: 'acknowledged' }, 'confirm its safety'],
    [{ ...covered, consent: 'crash_cut_gap_required' }, '--accept-crash-cut-gap'],
    [{ ...covered, consent: 'ds4432u_risk_required' }, '--accept-ds4432u-risk'],
    [{ ...covered, consent: 'crash_cut_gap_acknowledged', interlock: 'tripped' }, 'interlock has tripped'],
  ] as const) {
    publish(true, 'standard', op);
    expect(heat.disabled).toBe(true);
    expect(document.getElementById(heat.getAttribute('aria-describedby')!)?.textContent).toContain(text);
    fireEvent.click(heat);
  }
  expect(select).not.toHaveBeenCalled();
  publish(true, 'standard', { ...covered, consent: 'crash_cut_gap_acknowledged' });
  fireEvent.click(heat);
  expect(select).toHaveBeenCalledWith('heater');
  view.unmount();

  render(<AppShell />);
  publish(true, 'standard', { ...covered, pool_configured: false });
  expect(screen.getByText('No owner pool configured.')).toBeTruthy();
  publish(true, 'standard', { ...covered, hashing: true });
  expect(screen.getByText('Hashing observed.')).toBeTruthy();
  publish(true, 'standard', covered);
  expect(screen.getByText('Pool configured. Waiting for hashing.')).toBeTruthy();
});

it('saved_heater_waits_for_status_and_withdraws_on_false', async () => {
  const saved = JSON.stringify({ mode: 'heater' });
  localStorage.setItem('dcentos-settings', saved);
  localStorage.setItem('dcentos-nav-heater', 'heater-history');
  useMinerStore.setState({
    mode: 'heater', currentPage: 'heater-history',
    navState: { ...initial.navState, heater: 'heater-history' },
  });
  const write = vi.spyOn(api, 'updateConfig');
  render(<AppShell />);
  await waitFor(() => expect(screen.queryByText('Manage pools') || screen.queryByText('heater dashboard')).toBeTruthy());
  expect(screen.queryByText('heater dashboard')).toBeNull();
  expect(screen.getByText('Manage pools')).toBeTruthy();
  expect(screen.queryByText(reason)).toBeNull();
  publish();
  expect(screen.getByText(reason)).toBeTruthy();
  fireEvent.click(screen.getByText('Manage pools'));
  expect(useMinerStore.getState().currentPage).toBe('pools');
  expect(localStorage.getItem('dcentos-nav-standard')).toBe('pools');
  expect(localStorage.getItem('dcentos-nav-heater')).toBe('heater-history');
  publish(true);
  expect(await screen.findByText('heater dashboard')).toBeTruthy();
  expect(useMinerStore.getState().currentPage).toBe('heater-history');
  publish(false);
  expect(screen.queryByText('heater dashboard')).toBeNull();
  expect(useMinerStore.getState().currentPage).toBe('pools');
  act(() => useMinerStore.getState().setCurrentPage('help'));
  expect(screen.getByRole('link', { name: 'Fund the Sovereign Stack' })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Back to dashboard' }));
  expect(screen.getByText('Manage pools')).toBeTruthy();
  expect(useMinerStore.getState().mode).toBe('heater');
  expect(write).not.toHaveBeenCalled();
  expect(localStorage.getItem('dcentos-settings')).toBe(saved);
});

it('alternate_navigation_cannot_write_an_unavailable_heater', async () => {
  publish(true);
  const { result } = renderHook(useModeNavigation);
  const staleSwitch = result.current.switchMode;
  const write = vi.spyOn(api, 'updateConfig').mockResolvedValue({} as Awaited<ReturnType<typeof api.updateConfig>>);
  publish(false);
  await act(async () => { expect(await staleSwitch('heater', 'heater-history')).toBe(false); });
  expect(write).not.toHaveBeenCalled();
  expect(useMinerStore.getState().currentPage).toBe('dashboard');
  expect(useMinerStore.getState().toasts.at(-1)?.message).toBe(reason);

  act(() => useMinerStore.getState().setTaskHandoff({
    fromMode: 'heater', fromPage: 'heater-history', toMode: 'standard', toPage: 'pools',
  }));
  await act(async () => { expect(await result.current.returnFromTaskHandoff()).toBe(true); });
  expect(useMinerStore.getState().taskHandoff).toBeNull();
  expect(useMinerStore.getState().mode).toBe('standard');
  expect(write).not.toHaveBeenCalled();

  act(() => {
    useMinerStore.setState({ mode: 'heater' });
    useMinerStore.getState().setTaskHandoff({
      fromMode: 'heater', fromPage: 'heater-history', toMode: 'standard', toPage: 'pools',
    });
  });
  await act(async () => { expect(await result.current.returnFromTaskHandoff()).toBe(true); });
  expect(useMinerStore.getState().mode).toBe('heater');
  expect(write).not.toHaveBeenCalled();

  act(() => {
    useMinerStore.setState({ mode: 'hacker' });
    useMinerStore.getState().setTaskHandoff({
      fromMode: 'heater', fromPage: 'heater-history', toMode: 'hacker', toPage: 'console',
    });
  });
  await act(async () => { expect(await result.current.returnFromTaskHandoff()).toBe(true); });
  expect(useMinerStore.getState().mode).toBe('hacker');
  expect(write).not.toHaveBeenCalled();

  sessionStorage.setItem('hacker-gate-dismissed', '1');
  act(() => useMinerStore.setState({ mode: 'hacker', authenticated: true, sidebarCollapsed: true, currentPage: 'console' }));
  vi.spyOn(api, 'getDeviceCapability').mockRejectedValue(new Error('fixture has no descriptor'));
  render(<AdvancedDashboard />);
  fireEvent.click(screen.getByRole('button', { name: 'Palette' }));
  expect(screen.getByText('action-standard')).toBeTruthy();
  expect(screen.queryByText('action-heater')).toBeNull();
  publish(true);
  expect(screen.getByText('action-heater')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Current mode: Advanced. Click to cycle mode.' }));
  await waitFor(() => expect(useMinerStore.getState().mode).toBe('heater'));
  expect(write.mock.calls).toEqual([[{ mode: { active: 'heater' } }]]);
  act(() => useMinerStore.setState({ mode: 'hacker', currentPage: 'console' }));
  write.mockClear();
  publish(false);
  fireEvent.click(screen.getByRole('button', { name: 'Current mode: Advanced. Click to cycle mode.' }));
  await waitFor(() => expect(useMinerStore.getState().mode).toBe('standard'));
  expect(write.mock.calls).toEqual([[{ mode: { active: 'standard' } }]]);
});

function draft(step: string, setupPath = 'guided') {
  localStorage.setItem('dcentos-wizard-state', JSON.stringify({
    currentStepId: step, setupPath, mode: 'heater', safetyConfirmed: true,
  }));
}

it('wizard_gates_choice_resume_and_writes', async () => {
  draft('mode');
  publish();
  const done = vi.fn();
  const wizard = render(<SetupWizard setupStatus={null} onComplete={done} />);
  const heater = await screen.findByRole('radio', { name: /Heating/ }) as HTMLButtonElement;
  expect(heater.disabled).toBe(true);
  expect(screen.getByText(reason)).toBeTruthy();
  expect((screen.getByRole('radio', { name: /Standard/ }) as HTMLButtonElement).tabIndex).toBe(0);
  fireEvent.click(heater);
  expect((screen.getByRole('button', { name: /Continue to next step/ }) as HTMLButtonElement).disabled).toBe(true);
  expect(postedModes()).toEqual([]);
  wizard.unmount();
  draft('review');
  const resumed = render(<SetupWizard setupStatus={null} onComplete={done} />);
  expect((await screen.findByRole('radio', { name: /Heating/ }) as HTMLButtonElement).disabled).toBe(true);
  expect(postedModes()).toEqual([]);
  resumed.unmount();

  // Restoring an old guided Standard draft is not an explicit choice to leave home.
  localStorage.setItem('dcentos-wizard-state', JSON.stringify({
    currentStepId: 'review', setupPath: 'guided', mode: 'standard', safetyConfirmed: true,
  }));
  publish(false, 'heater');
  const veto = vi.spyOn(window, 'confirm').mockReturnValue(false);
  const oldDraft = render(<SetupWizard setupStatus={null} onComplete={done} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Save idle setup' }));
  expect(veto).toHaveBeenCalledWith('Change the saved operating mode from Heating (home) to Standard?');
  expect((await screen.findByRole('alert')).textContent).toBe('Operating mode change cancelled.');
  expect(postedModes()).toEqual([]);
  oldDraft.unmount();
  veto.mockRestore();

  // Positive at review, withdrawn while an earlier setup POST is still pending.
  draft('review', 'quick');
  publish(true, 'heater');
  let release!: () => void;
  const safety = vi.spyOn(api, 'skipSafety').mockImplementationOnce(() => new Promise(resolve => {
    release = () => resolve({ persisted: true });
  }));
  const review = render(<SetupWizard setupStatus={null} onComplete={done} />);
  fireEvent.click(screen.getByRole('button', { name: 'Save idle setup' }));
  await waitFor(() => expect(safety).toHaveBeenCalledTimes(1));
  publish(false);
  await act(async () => release());
  expect((await screen.findByRole('alert')).textContent).toBe(reason);
  expect(postedModes()).toEqual([]);
  expect(done).not.toHaveBeenCalled();
  review.unmount();

  for (const shortcut of ['quick', 'skip']) {
    draft(shortcut === 'quick' ? 'review' : 'welcome', 'quick');
    publish(false, 'heater');
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const view = render(<SetupWizard setupStatus={{ current: { mode: 'home' }, auth: { password_set: true } } as SetupStatusResponse} onComplete={done} />);
    if (shortcut === 'skip') fireEvent.click(screen.getByRole('button', { name: /Skip - I know/ }));
    const submit = screen.getByRole('button', { name: shortcut === 'skip' ? /Skip — open dashboard/ : /Save idle setup|Apply configuration/i });
    fireEvent.click(submit);
    await waitFor(() => expect(confirm).toHaveBeenCalledWith(expect.stringMatching(/Heating.*to Standard/)));
    expect((await screen.findByRole('alert')).textContent).toBe('Operating mode change cancelled.');
    expect(postedModes()).toEqual([]);
    confirm.mockReturnValue(true);
    fireEvent.click(submit);
    await waitFor(() => expect(postedModes()).toEqual(['standard']));
    view.unmount();
    confirm.mockRestore();
    fetchMock.mockClear();
  }

  draft('welcome');
  publish(true, 'heater');
  render(<SetupWizard setupStatus={null} onComplete={done} />);
  fireEvent.click(screen.getByRole('button', { name: /Skip - I know/ }));
  fireEvent.click(screen.getByRole('button', { name: /Skip — open dashboard/ }));
  await waitFor(() => expect(done).toHaveBeenCalledWith(expect.objectContaining({ mode: 'heater' })));
  expect(postedModes()).toEqual(['home']);
});
