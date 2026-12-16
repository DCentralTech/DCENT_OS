// @vitest-environment jsdom
import { cleanup, render } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { Am1MiningEvidence } from './Am1MiningEvidence';

afterEach(cleanup);

it.each(['setup', 'status'] as const)('shows the scoped evidence and hazard on %s', surface => {
  for (const [board, level, result, hazard] of [
    ['am1-s9', 'S', 'BM1387', 'hashboards powered'],
    ['am1-s9i', 'S', 'BM1387', 'hashboards powered'],
    ['am1-s9j', 'S', 'BM1387', 'hashboards powered'],
    ['am1-s9se', 'S', 'BM1393', 'hashboards powered'],
    ['am1-s9k', 'S', 'BM1393', 'hashboards powered'],
    ['am1-s15', 'S', 'BM1391', 'rail shutdown'],
    ['am1-t15', 'S', 'BM1391', 'rail shutdown'],
    ['am1-t9plus', 'U', 'no verified carrier', 'power controller'],
  ]) {
    const view = render(<Am1MiningEvidence board={board} surface={surface} />);
    const banner = view.getByRole('status');
    expect(banner.textContent).toContain(board);
    expect(banner.textContent).toContain('Class ' + level);
    expect(banner.textContent).toContain(result);
    expect(banner.querySelector('[data-mining-risk]')?.textContent).toContain(hazard);
    expect(banner.parentElement?.getAttribute('data-mining-evidence')).toBe(surface);
    view.unmount();
  }
});

it.each([null, 'am1-s9-other', 'BM1393', 'constructor'])('requires an exact declared identity for %s', board => {
  const view = render(<Am1MiningEvidence board={board} surface="status" />);
  expect(view.queryByRole('status')).toBeNull();
});
