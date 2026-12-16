// @vitest-environment jsdom

import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { MiningWorkPostureResponse, RecentShareEvent, StatusResponse } from '../../api/types';

const NOW = 1_792_800_000_000;
let mockStatus: StatusResponse | null = null;
let mockPosture: MiningWorkPostureResponse | null = null;
let mockHistory: RecentShareEvent[] = [];

vi.mock('../../api/client', () => ({
  api: {
    getMiningWorkPosture: vi.fn(async () => mockPosture),
    getShareHistory: vi.fn(async () => ({ events: mockHistory })),
  },
}));
vi.mock('../../store/miner', () => ({
  useMinerStore: (selector: (state: { status: StatusResponse | null; setCurrentPage: () => void }) => unknown) =>
    selector({ status: mockStatus, setCurrentPage: () => undefined }),
}));
vi.mock('../../fx/rewardBus', () => ({
  rewardBus: { subscribe: vi.fn(() => () => undefined) },
}));
vi.mock('./TransportChip', () => ({ TransportChip: () => null }));

import { FirstShareWatchCard } from './FirstShareWatchCard';

function status(unresolved?: number, rejected = 0): StatusResponse {
  return {
    accepted: 0,
    rejected,
    pool: {
      url: 'stratum+tcp://pool.example:3333',
      status: 'Authorized',
      failover: { shares_unresolved: unresolved },
    },
  } as unknown as StatusResponse;
}

function event(result: string, timestamp_ms = NOW): RecentShareEvent {
  return { result, timestamp_ms, job_id: 'fixture-job', protocol_meta_present: true };
}

async function mountWatch() {
  await act(async () => { render(<FirstShareWatchCard />); });
}

function submittedStep() {
  return screen.getByTestId('first-share-step-submitted');
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.spyOn(Date, 'now').mockReturnValue(NOW);
  localStorage.clear();
  localStorage.setItem('dcentos-first-share-watch', 'pending');
  localStorage.setItem('dcentos-first-share-watch-baseline', JSON.stringify({
    accepted: 0, rejected: 0, capturedAt: NOW,
  }));
  mockStatus = status();
  mockPosture = null;
  mockHistory = [];
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.clear();
});

describe('FirstShareWatchCard submission evidence', () => {
  it('keeps unknown writes uncertain without confirming submitted or accepted', async () => {
    mockStatus = status(3);
    await mountWatch();
    expect(submittedStep().classList.contains('is-done')).toBe(false);
    expect(submittedStep().textContent).toContain('3 unresolved share write attempts; pool receipt is not confirmed.');
    expect(screen.getByTestId('first-share-step-accepted').classList.contains('is-done')).toBe(false);
  });

  it('does not turn the legacy unresolved alias into submission proof', async () => {
    mockStatus = {
      ...status(),
      pool: { ...status().pool, failover: { unresolved_submit_count: 1 } },
    } as unknown as StatusResponse;
    await mountWatch();
    expect(submittedStep().classList.contains('is-done')).toBe(false);
    expect(submittedStep().textContent).toContain('1 unresolved share write attempt; pool receipt is not confirmed.');
  });

  it.each(['stale', 'local_invalid', 'local-invalid', 'error', 'unknown', 'lucky'])(
    'does not treat %s history as a pool submission verdict', async result => {
      mockHistory = [event(result)];
      await mountWatch();
      expect(submittedStep().classList.contains('is-done')).toBe(false);
    },
  );

  it('ignores accepted history from before the watch baseline', async () => {
    mockHistory = [event('accepted', NOW - 1)];
    await mountWatch();
    expect(submittedStep().classList.contains('is-done')).toBe(false);
  });

  it('ignores a pool-verdict label without a finite timestamp', async () => {
    mockHistory = [event('accepted', Number.NaN)];
    await mountWatch();
    expect(submittedStep().classList.contains('is-done')).toBe(false);
  });

  it.each(['accepted', 'rejected'])(
    'accepts an in-window published %s verdict as submission evidence', async result => {
      mockHistory = [event(result)];
      await mountWatch();
      expect(submittedStep().classList.contains('is-done')).toBe(true);
      expect(submittedStep().textContent).toContain('A pool verdict confirms that a share reached the pool.');
    },
  );

  it('uses a rejected-counter increase despite unrelated local-error history', async () => {
    mockStatus = status(2, 1);
    mockHistory = [event('local_invalid')];
    await mountWatch();
    expect(submittedStep().classList.contains('is-done')).toBe(true);
    expect(submittedStep().textContent).not.toContain('pool receipt is not confirmed');
  });
});
