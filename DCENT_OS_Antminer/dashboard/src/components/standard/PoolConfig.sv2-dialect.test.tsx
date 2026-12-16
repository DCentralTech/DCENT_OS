// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const getPools = vi.fn();
const configurePools = vi.fn();
vi.mock('../../api/client', () => ({
  api: {
    getPools: (...args: unknown[]) => getPools(...args),
    configurePools: (...args: unknown[]) => configurePools(...args),
  },
  ApiError: class ApiError extends Error {},
}));
vi.mock('../../store/miner', () => {
  const state = { addAlert: vi.fn(), addToast: vi.fn() };
  return { useMinerStore: (selector: (s: typeof state) => unknown) => selector(state) };
});

import { PoolConfig } from './PoolConfig';

const pool = (index: number, dialect?: string) => ({
  id: index, priority: index, url: `stratum+tcp://pool${index}.invalid:3333`,
  worker: `worker${index}`, status: 'configured', stratum_active: false,
  difficulty: 0, accepted: 0, rejected: 0, last_share_s: 0,
  protocol: 'sv2', ...(dialect === undefined ? {} : { sv2_mining_dialect: dialect }),
});

beforeEach(() => {
  vi.clearAllMocks();
  configurePools.mockResolvedValue({ status: 'ok' });
});
afterEach(cleanup);

describe('PoolConfig SV2 dialect persistence', () => {
  it('default_pool_editor_hides_sv2_and_preserves_inherited_dialect', async () => {
    getPools.mockResolvedValue({ pools: [{
      ...pool(0, 'legacy_braiins'), protocol: 'auto', inherit_sv2_mining_dialect: true,
    }] });
    render(<PoolConfig />);
    await screen.findByDisplayValue('worker0');
    expect(screen.queryByRole('option', { name: 'Stratum V2 only' })).toBeNull();
    expect(screen.queryByPlaceholderText('stratum2+tcp://pool:port')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Save Pools' }));
    await waitFor(() => expect(configurePools).toHaveBeenCalledTimes(1));
    const saved = configurePools.mock.calls[0][0].pools[0];
    expect(saved.inherit_sv2_mining_dialect).toBe(true);
    expect(saved).not.toHaveProperty('sv2_mining_dialect');

    fireEvent.click(screen.getByRole('button', { name: /^Braiins Pool\b/ }));
    const added = screen.getByRole('combobox', { name: 'Pool 2 protocol' }) as HTMLSelectElement;
    expect(added.value).toBe('sv1');
    expect(screen.queryByRole('option', { name: 'Stratum V2 only' })).toBeNull();
  });

  it('preserves explicit primary and failover dialects through an ordinary save', async () => {
    getPools.mockResolvedValue({ pools: [pool(0, 'sri_min_ntime'), pool(1, 'sri_min_ntime'), pool(2, 'legacy_braiins')] });
    render(<PoolConfig />);
    await screen.findByDisplayValue('worker0');
    fireEvent.change(screen.getByDisplayValue('worker0'), { target: { value: 'edited-worker' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Pools' }));
    await waitFor(() => expect(configurePools).toHaveBeenCalledTimes(1));
    const saved = configurePools.mock.calls[0][0].pools;
    expect(saved.map((p: { sv2_mining_dialect: string }) => p.sv2_mining_dialect))
      .toEqual(['sri_min_ntime', 'sri_min_ntime', 'legacy_braiins']);
    expect(saved[0].worker).toBe('edited-worker');
  });

  it('uses the historical default only when an older API omits the field', async () => {
    getPools.mockResolvedValue({ pools: [pool(0)] });
    render(<PoolConfig />);
    await screen.findByDisplayValue('worker0');
    fireEvent.click(screen.getByRole('button', { name: 'Save Pools' }));
    await waitFor(() => expect(configurePools).toHaveBeenCalledTimes(1));
    expect(configurePools.mock.calls[0][0].pools[0].sv2_mining_dialect).toBe('legacy_braiins');
  });

  it('preserves an invalid persisted choice for API validation instead of silently changing it', async () => {
    getPools.mockResolvedValue({ pools: [pool(0, 'unknown-dialect')] });
    render(<PoolConfig />);
    await screen.findByDisplayValue('worker0');
    fireEvent.click(screen.getByRole('button', { name: 'Save Pools' }));
    await waitFor(() => expect(configurePools).toHaveBeenCalledTimes(1));
    expect(configurePools.mock.calls[0][0].pools[0].sv2_mining_dialect).toBe('unknown-dialect');
  });
});
