// @vitest-environment jsdom
import { readFileSync } from 'node:fs';

import { createElement } from 'react';
import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { useMinerStore } from '../../store/miner';
import { CompanionCard } from './CompanionCard';

const source = readFileSync('src/components/common/CompanionCard.tsx', 'utf8');

describe('CompanionCard power honesty', () => {
  it('unlocks wall-power achievements only from live wall-power telemetry', () => {
    expect(source).toContain("import { getLivePowerEfficiencyJth, getLiveWallWatts } from '../../utils/power'");
    expect(source).toContain('const wallWatts = getLiveWallWatts(power)');
    expect(source).toContain('const efficiencyJth = getLivePowerEfficiencyJth(power)');
    expect(source).toContain('Reach 500 W live at the wall.');
    expect(source).toContain("id: 'efficiency-burn', name: 'Efficiency Burn', hint: 'Observe efficiency with live wall power.', test: c => c.efficiencyJth > 0 }");
    expect(source).not.toContain('85 J/TH');
    expect(source).not.toContain('getWallWatts(power)');
    expect(source).not.toContain("typeof power.efficiency_jth === 'number'");
  });

  const initial = useMinerStore.getState();
  const storageKey = 'dcentos-companion-v1:local';
  afterEach(() => {
    cleanup();
    localStorage.removeItem(storageKey);
    useMinerStore.setState(initial, true);
  });

  it('earns and retains the efficiency observation only after a live frame', () => {
    const fallback = {
      wall_watts: 350, efficiency_jth: 100, source: 'static_model_fallback', live_power_available: false,
    };
    useMinerStore.setState({
      status: { chains: [] } as typeof initial.status,
      stats: { power: fallback } as typeof initial.stats,
      systemInfo: null,
    });
    const card = render(createElement(CompanionCard));
    const achievement = screen.getByText('Efficiency Burn').closest('[aria-label]')!;
    expect(achievement.getAttribute('title')).toBe('Efficiency Burn: Observe efficiency with live wall power.');
    expect(achievement.getAttribute('aria-label')).toBe('Efficiency Burn: locked. Observe efficiency with live wall power.');
    expect(achievement.classList.contains('unlocked')).toBe(false);

    act(() => useMinerStore.setState({
      stats: { power: { ...fallback, source: 'pmbus', live_power_available: true } } as typeof initial.stats,
    }));
    expect(achievement.getAttribute('aria-label')).toContain('unlocked.');
    expect(JSON.parse(localStorage.getItem(storageKey)!).achievements).toContain('efficiency-burn');

    card.unmount();
    useMinerStore.setState({ stats: { power: fallback } as typeof initial.stats });
    render(createElement(CompanionCard));
    expect(screen.getByLabelText(/^Efficiency Burn: unlocked/)).toBeTruthy();
  });
});
