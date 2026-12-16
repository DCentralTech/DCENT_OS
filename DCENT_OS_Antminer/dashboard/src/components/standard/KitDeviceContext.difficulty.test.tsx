/** @vitest-environment jsdom */
/* KitDeviceContext — the live session difficulty on the mining view (W4C
 * residual, dashboard-readout lane 2026-10-13).
 *
 * Pins the honesty contract of the Pool hero KPI's difficulty line:
 *   - a MEASURED number renders formatted, straight from the websocket-stats
 *     pool state the caller formatted;
 *   - an unreported difficulty (0 / absent) renders the explicit
 *     "not reported" line — never a placeholder number, never blank;
 *   - the line carries the pool_target_difficulty glossary tooltip so the
 *     pool-target vs achieved-difficulty truth contract travels with it;
 *   - omitting the prop renders no difficulty line (back-compat).
 */

import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { useMinerStore } from '../../store/miner';
import { KitDeviceContext } from './KitDeviceContext';

const BASE_PROPS = {
  hashrateValue: '13.5',
  hashrateUnit: 'TH/s',
  hashrateLabel: 'Live Hashrate',
  showHashrate: true,
  hashrateFlashClass: '',
  hashrateSpark: [1, 2, 3, 4, 5, 6],
  isProxyTelemetry: false,
  topKpiStatus: 'Mining',
  uptimeValue: '2h',
  uptimeFlashClass: '',
  poolDisplay: 'Mining',
  poolHost: 'pool.example',
  poolLive: true,
  sharesValue: '128/0',
  sharesSub: '3/3 chains · live',
};

beforeEach(() => {
  useMinerStore.setState({ systemInfo: null });
});

afterEach(() => {
  cleanup();
});

describe('KitDeviceContext session-difficulty line', () => {
  it('renders the formatted live session difficulty from the websocket pool state', () => {
    render(
      <KitDeviceContext
        {...BASE_PROPS}
        poolDifficulty="Difficulty 65,536"
      />,
    );
    expect(screen.getByTestId('hero-kpi-pool-difficulty')?.textContent).toBe('Difficulty 65,536');
  });

  it('renders "not reported" when the daemon has not reported a difficulty', () => {
    render(
      <KitDeviceContext
        {...BASE_PROPS}
        poolDifficulty="Difficulty not reported"
      />,
    );
    const line = screen.getByTestId('hero-kpi-pool-difficulty');
    expect(line.textContent).toBe('Difficulty not reported');
    expect(line.textContent).not.toMatch(/\d{2,}/);
  });

  it('carries the pool_target_difficulty glossary explanation as its tooltip', () => {
    render(
      <KitDeviceContext
        {...BASE_PROPS}
        poolDifficulty="Difficulty 65,536"
      />,
    );
    const line = screen.getByTestId('hero-kpi-pool-difficulty');
    expect(line.getAttribute('data-tooltip')).toContain('minimum difficulty the pool requires');
    expect(line.getAttribute('data-tooltip')).toContain('NOT how hard');
  });

  it('renders no difficulty line when the prop is omitted', () => {
    render(<KitDeviceContext {...BASE_PROPS} />);
    expect(screen.queryByTestId('hero-kpi-pool-difficulty')).toBeNull();
  });
});
