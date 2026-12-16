/** @vitest-environment jsdom */

// P6 (wave 9) — Logs-page text search. Pins the composition contract:
// search filters what is RENDERED on top of the level filter, an empty
// search is a pure passthrough, a matching-nothing search gets its own
// honest empty state (distinct from "no logs"), and the search never
// invents log rows that do not exist in the store.

import { cleanup, render, screen, fireEvent, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { useMinerStore, type LogEntry } from '../../store/miner';
import { LogsPage } from './LogsPage';

const mockApi = vi.hoisted(() => ({
  getLogManifest: vi.fn(),
  getDebugLog: vi.fn(),
}));

vi.mock('../../api/client', () => mockApi);

// Same locale mock discipline as FleetView.test: t() returns the fallback so
// the tests pin the English copy that ships as the en values.
vi.mock('../../i18n/i18n', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../i18n/i18n')>();
  return { ...actual, useTranslation: () => ({ t: (key: string, fallback?: string) => fallback ?? key }) };
});

function entry(id: number, level: LogEntry['level'], message: string): LogEntry {
  return { id, timestamp: Date.now(), level, source: 'system', message };
}

function seedLogs(entries: LogEntry[]) {
  useMinerStore.setState({ logEntries: entries, wsConnected: true });
}

afterEach(() => {
  cleanup();
  localStorage.clear();
});

beforeEach(() => {
  vi.clearAllMocks();
  mockApi.getLogManifest.mockResolvedValue({ sources: [], limitations: [] });
  mockApi.getDebugLog.mockResolvedValue({ lines: [] });
});

describe('LogsPage text search (P6)', () => {
  const logs: LogEntry[] = [
    entry(1, 'info', 'stratum: subscribed to pool example'),
    entry(2, 'warn', 'chain 0 temperature sensor slow to answer'),
    entry(3, 'error', 'stratum: share rejected as stale'),
    entry(4, 'info', 'work dispatcher committed 36-word frame'),
  ];

  it('renders every entry when the search is empty (passthrough)', () => {
    seedLogs(logs);
    render(<LogsPage />);

    expect(screen.getByText(/subscribed to pool example/)).toBeTruthy();
    expect(screen.getByText(/temperature sensor slow/)).toBeTruthy();
    expect(screen.getByText(/share rejected as stale/)).toBeTruthy();
    expect(screen.getByText(/committed 36-word frame/)).toBeTruthy();
  });

  it('filters rendered rows to case-insensitive message matches', () => {
    seedLogs(logs);
    render(<LogsPage />);

    const input = screen.getByTestId('logs-search-input') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'STRATUM' } });

    expect(screen.getByText(/subscribed to pool example/)).toBeTruthy();
    expect(screen.getByText(/share rejected as stale/)).toBeTruthy();
    expect(screen.queryByText(/temperature sensor slow/)).toBeNull();
    expect(screen.queryByText(/committed 36-word frame/)).toBeNull();

    // Match count composes the level+search pipeline.
    const split = screen.getByTestId('logs-source-split');
    expect(split.textContent).toContain('2');
    expect(split.textContent).toContain('matching entries');
  });

  it('composes with the level filter (level first, then text)', () => {
    seedLogs(logs);
    render(<LogsPage />);

    fireEvent.change(screen.getByTestId('logs-search-input'), { target: { value: 'stratum' } });
    // Level filter narrows to error rows only.
    fireEvent.click(screen.getByRole('button', { name: 'Show error log entries' }));

    expect(screen.getByText(/share rejected as stale/)).toBeTruthy();
    expect(screen.queryByText(/subscribed to pool example/)).toBeNull();
  });

  it('shows the dedicated no-match empty state and clears back to the full stream', () => {
    seedLogs(logs);
    render(<LogsPage />);

    fireEvent.change(screen.getByTestId('logs-search-input'), { target: { value: 'zebra-unicorn' } });

    const empty = screen.getByTestId('logs-search-empty');
    expect(within(empty).getByText('No matching log entries')).toBeTruthy();
    // The generic "no logs" empty state must not fire for a search miss.
    expect(screen.queryByTestId('logs-page-empty')).toBeNull();

    fireEvent.click(within(empty).getByTestId('logs-search-empty-clear'));
    expect(screen.getByText(/subscribed to pool example/)).toBeTruthy();
  });

  it('whitespace-only search behaves as no search', () => {
    seedLogs(logs);
    render(<LogsPage />);

    fireEvent.change(screen.getByTestId('logs-search-input'), { target: { value: '   ' } });
    expect(screen.getByText(/temperature sensor slow/)).toBeTruthy();
    expect(screen.queryByTestId('logs-search-empty')).toBeNull();
    expect(screen.queryByTestId('logs-search-clear')).toBeNull();
  });
});
