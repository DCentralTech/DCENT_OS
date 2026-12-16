// @vitest-environment jsdom

import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { getSessionToken, setSessionToken, setVolatilePassword } from '../../api/credentials';
import { SetupWizard } from './SetupWizard';

const draftKey = 'dcentos-wizard-state';
const fixturePassword = 'fixture-password-123';

function saveDraft(currentStepId: string, extra = {}) {
  localStorage.setItem(draftKey, JSON.stringify({
    setupPath: 'quick', currentStepId, mode: 'standard', ...extra,
  }));
}

function mockDaemon() {
  let attempts = 0;
  const fetchMock = vi.fn(async (input: string, _init?: RequestInit) => {
    if (input === '/api/system/info') {
      return Response.json({ board: 'am2-s23e-u2h' });
    }
    if (input === '/api/auth/setup') {
      if (++attempts === 1) {
        return Response.json({
          error: 'Device security is initializing',
          detail: 'Please retry password setup shortly.',
          retryable: true,
        }, { status: 503, headers: { 'Retry-After': '5', 'Cache-Control': 'no-store' } });
      }
      return Response.json({ session: { session_token: 'test-session' } });
    }
    return Response.json({ status: 'ok', persisted: true });
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

beforeEach(() => {
  localStorage.clear();
  setSessionToken(null);
  setVolatilePassword(null);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('keeps the review open after a deferred password setup and retries on the next Apply', async () => {
  saveDraft('password');
  const fetchMock = mockDaemon();
  render(<SetupWizard onComplete={vi.fn()} />);

  fireEvent.change(screen.getByLabelText('Password (optional)'), { target: { value: fixturePassword } });
  fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: fixturePassword } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue to next step' }));
  fireEvent.click(screen.getByRole('checkbox', { name: /I confirm the miner/ }));
  const apply = screen.getByRole('button', { name: 'Save idle setup' }) as HTMLButtonElement;

  fireEvent.click(apply);
  expect((await screen.findByRole('alert')).textContent).toBe('Please retry password setup shortly.');
  expect(apply.disabled).toBe(false);
  const writes = fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST');
  expect(writes.map(([path]) => path)).toEqual(['/api/auth/setup']);
  expect(getSessionToken()).toBeNull();

  const draft = JSON.parse(localStorage.getItem(draftKey) ?? '{}');
  expect(draft).toMatchObject({ currentStepId: 'review', ownerPasswordPending: true });
  expect(draft).not.toHaveProperty('password');
  expect(draft).not.toHaveProperty('confirmPassword');

  fireEvent.click(apply);
  await waitFor(() => expect(fetchMock.mock.calls.filter(([path]) => path === '/api/setup/complete')).toHaveLength(1));
  expect(fetchMock.mock.calls.map(([path]) => path)).not.toContain('/api/action/reboot');
  const authCalls = fetchMock.mock.calls.filter(([path]) => path === '/api/auth/setup');
  expect(authCalls.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
    { password: fixturePassword }, { password: fixturePassword },
  ]);
  expect(fetchMock.mock.calls.map(([path]) => path)).toContain('/api/setup/complete');
  expect(getSessionToken()).toBe('test-session');
});

it.each([
  { ownerPasswordPending: true },
  { password: fixturePassword, confirmPassword: fixturePassword },
])('asks for reentry when a saved review contained a pending owner password', async (stored) => {
  saveDraft('review', stored);
  mockDaemon();
  render(<SetupWizard onComplete={vi.fn()} />);

  const input = await screen.findByLabelText('Password (optional)') as HTMLInputElement;
  expect(input.value).toBe('');
  const draft = JSON.parse(localStorage.getItem(draftKey) ?? '{}');
  expect(draft.currentStepId).toBe('password');
  expect(draft).not.toHaveProperty('password');
  expect(draft).not.toHaveProperty('confirmPassword');
});

it('retains the saved review step when the operator left the password blank', async () => {
  saveDraft('review');
  mockDaemon();
  render(<SetupWizard onComplete={vi.fn()} />);

  expect(await screen.findByRole('heading', { name: 'Review' })).toBeTruthy();
});

it('removes legacy pool credentials and requires password reentry on resume', async () => {
  saveDraft('review', {
    pool: { url: 'stratum+tcp://fixture:legacy-secret@pool.example:3333', worker: 'fixture.worker', password: fixturePassword },
  });
  mockDaemon();
  render(<SetupWizard onComplete={vi.fn()} />);

  const input = await screen.findByLabelText('Pool password') as HTMLInputElement;
  expect(input.value).toBe('');
  expect(input.getAttribute('aria-required')).toBe('true');
  const stored = localStorage.getItem(draftKey) ?? '{}';
  expect(stored).not.toContain(fixturePassword);
  expect(stored).not.toContain('legacy-secret');
  expect(JSON.parse(stored)).toMatchObject({ currentStepId: 'pool', poolPasswordPending: true });
});

it('leaves commissioning incomplete when PSU variant readback disagrees', async () => {
  saveDraft('review', { psuOverrideEnabled: true, psuHardwareVariant: 'loki' });
  const fetchMock = mockDaemon();
  const fallback = fetchMock.getMockImplementation()!;
  fetchMock.mockImplementation((path, init) => path === '/api/config/psu-override'
    ? Promise.resolve(Response.json({
      status: 'ok', persisted: true, variant_surfaces_agree: false, message: 'PSU variant readback disagrees',
    }))
    : fallback(path, init));
  render(<SetupWizard onComplete={vi.fn()} />);

  fireEvent.click(await screen.findByRole('checkbox', { name: /I confirm the miner/ }));
  fireEvent.click(screen.getByRole('button', { name: 'Save idle setup' }));
  expect((await screen.findByRole('alert')).textContent).toBe('PSU variant readback disagrees');
  expect(fetchMock.mock.calls.map(([path]) => path)).not.toContain('/api/setup/complete');
  expect(fetchMock.mock.calls.map(([path]) => path)).not.toContain('/api/action/reboot');
});
