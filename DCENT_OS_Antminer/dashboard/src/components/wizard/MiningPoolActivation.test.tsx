// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { useMinerStore } from '../../store/miner';
import type { StatusResponse } from '../../api/types';
import { SetupWizard } from './SetupWizard';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  localStorage.clear();
});

it('keeps untouched Heating recommendations out of setup and saves only deliberate pool input', async () => {
  useMinerStore.getState().setStatus({
    mode: 'heater', mining_capable: true, chains: [], fans: { pwm: 0, rpm: 0 },
    mining_operation: { consent: 'covered', interlock: 'clear', pool_configured: false, hashing: false },
  } as StatusResponse);
  const fetchMock = vi.fn(async (_path: string, _init?: RequestInit) =>
    Response.json({ persisted: true, needs_setup: false }));
  vi.stubGlobal('fetch', fetchMock);
  const poolWrites = () => fetchMock.mock.calls.filter(([path]) => path === '/api/setup/step5-pool');

  for (const configure of [false, true]) {
    localStorage.setItem('dcentos-wizard-state', JSON.stringify({
      setupPath: 'quick', currentStepId: 'pool', mode: 'heater',
    }));
    const view = render(<SetupWizard onComplete={vi.fn()} />);
    const url = await screen.findByRole('textbox', { name: /Stratum URL/ }) as HTMLInputElement;
    expect(url.value).toBe('');
    const wallet = screen.getByLabelText('Your Bitcoin address') as HTMLInputElement;
    expect(wallet.value).toBe('');
    if (configure) {
      fireEvent.change(url, { target: { value: 'stratum+tcp://owner.invalid:3333' } });
      fireEvent.change(wallet, { target: { value: 'owner' } });
      fireEvent.click(screen.getByRole('button', { name: 'Continue to next step' }));
    } else {
      fireEvent.click(screen.getByRole('button', { name: 'Skip this step' }));
    }
    fireEvent.click(screen.getByRole('button', { name: 'Continue to next step' }));
    fireEvent.click(screen.getByRole('checkbox', { name: /I confirm the miner/ }));
    fireEvent.click(screen.getByRole('button', { name: configure ? 'Apply configuration' : 'Save idle setup' }));
    await waitFor(() => expect(fetchMock.mock.calls.filter(([path]) => path === '/api/setup/complete'))
      .toHaveLength(configure ? 2 : 1));
    expect(poolWrites()).toHaveLength(configure ? 1 : 0);
    expect(fetchMock.mock.calls.map(([path]) => path)).not.toContain('/api/action/reboot');
    if (configure) {
      expect(JSON.parse(String(poolWrites()[0][1]?.body))).toEqual({
        url: 'stratum+tcp://owner.invalid:3333', worker: 'owner.my-miner', password: 'x',
      });
    }
    view.unmount();
  }
});
