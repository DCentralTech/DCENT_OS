// @vitest-environment jsdom
//
// Chain-observability lane (wave 12) — ChainTagLedgerPanel contract tests.
//
// Pins that the dashboard readout:
//   1. renders the RX cross-check verdicts (matched / mismatch /
//      impossible / checks) and the per-path producer pills from a
//      published ledger,
//   2. renders NOTHING on honest absence (no route on an older daemon,
//      or a null ledger before the first mining-loop publish) — never a
//      fabricated zero panel,
//   3. shows the mismatch pill as a plain count (a HW-error-class
//      accounting DIAGNOSTIC — the share-gate wording rides on the
//      daemon payload + operator doc, not the pill copy),
//   4. carries the one-line ledger readout for at-a-glance triage.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';

import type { ChainTagLedgerInfoResponse } from '../../api/types';

let mockInfo: ChainTagLedgerInfoResponse | null = null;

vi.mock('../../api/client', () => ({
  api: {
    getChainTagLedgerInfo: vi.fn(async () => mockInfo),
  },
}));

import { ChainTagLedgerPanel } from './ChainTagLedgerPanel';

function publishedLedger(): ChainTagLedgerInfoResponse {
  return {
    law: 'e15_9_6_source_chain_index_nibble',
    runtime_slots: 4,
    share_gate: 'full_header_validation_only',
    mismatch_policy: 'hw_error_class_accounting_never_share_gate',
    supported_generations: ['BM1362', 'BM1366', 'BM1368', 'BM1370'],
    ledger: {
      paths: [
        {
          path: 'native_multi_uart',
          tagged: 4102,
          tagged_by_slot: [1368, 1367, 1367, 0],
          slot0_degenerate: 1368,
          not_taggable: 3,
          refused: 0,
        },
        {
          path: 'am2_dual_chain',
          tagged: 0,
          tagged_by_slot: [0, 0, 0, 0],
          slot0_degenerate: 0,
          not_taggable: 0,
          refused: 0,
        },
      ],
      retag_by_generation: [
        { generation: 'BM1362', tagged: 0 },
        { generation: 'BM1366', tagged: 4102 },
        { generation: 'BM1368', tagged: 0 },
        { generation: 'BM1370', tagged: 0 },
      ],
      checks: 4094,
      matched: 4092,
      mismatched: 1,
      out_of_range: 1,
    },
    ledger_source: 'serial_mining.amlogic_multi_uart',
    ledger_line:
      'chain-tags tagged=4102(slot0=1368 not_taggable=3 refused=0) checks=4094 matched=4092 mismatch=1 oor=1',
  };
}

beforeEach(() => {
  mockInfo = null;
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('ChainTagLedgerPanel', () => {
  it('renders the cross-check verdicts and per-path producer pills', async () => {
    mockInfo = publishedLedger();
    render(<ChainTagLedgerPanel />);

    await waitFor(() => {
      expect(screen.getByTestId('chain-tag-ledger-panel')).toBeTruthy();
    });
    const panel = screen.getByTestId('chain-tag-ledger-panel');
    expect(panel.getAttribute('data-mismatched')).toBe('1');
    expect(panel.getAttribute('data-source')).toBe('serial_mining.amlogic_multi_uart');

    // RX cross-check verdicts (4092/4094 = 99.95% -> one decimal place).
    expect(screen.getByText('4092 (100.0%)')).toBeTruthy();
    // Mismatch + impossible pills carry the raw counts (scoped — both
    // are 1 in this fixture).
    expect(panel.querySelector('[data-pill="mismatch"]')?.textContent).toContain('1');
    expect(panel.querySelector('[data-pill="impossible"]')?.textContent).toContain('1');
    expect(panel.querySelector('[data-pill="checks"]')?.textContent).toContain('4094');

    // Per-path producer pill: only the ACTIVE path renders (the all-zero
    // am2 path stays absent — honest, not a fabricated zero row).
    expect(panel.textContent).toContain('native multi-UART');
    expect(panel.textContent).not.toContain('AM2 dual-chain');
    expect(panel.textContent).toContain('tagged 4102');

    // The mismatch pill copy must NOT claim share gating either way —
    // the diagnostic wording lives on the pill title (tooltip).
    const mismatchPill = panel.querySelector('[data-pill="mismatch"]');
    expect(mismatchPill).toBeTruthy();
    expect(mismatchPill?.getAttribute('title')).toContain('NEVER a share gate');
  });

  it('renders the one-line ledger readout verbatim', async () => {
    mockInfo = publishedLedger();
    render(<ChainTagLedgerPanel />);
    await waitFor(() => {
      expect(screen.getByTestId('chain-tag-ledger-line')).toBeTruthy();
    });
    expect(screen.getByTestId('chain-tag-ledger-line').textContent).toBe(
      'chain-tags tagged=4102(slot0=1368 not_taggable=3 refused=0) checks=4094 matched=4092 mismatch=1 oor=1'
    );
  });

  it('renders nothing on honest absence (no route)', async () => {
    mockInfo = null; // older daemon: 404/501 mapped to null
    const { container } = render(<ChainTagLedgerPanel />);
    // Let one poll cycle settle.
    await new Promise(r => setTimeout(r, 10));
    expect(container.firstChild).toBeNull();
    expect(screen.queryByTestId('chain-tag-ledger-panel')).toBeNull();
  });

  it('renders nothing before the first mining-loop publish (null ledger)', async () => {
    mockInfo = {
      ...publishedLedger(),
      ledger: null,
      ledger_source: null,
      ledger_line: null,
    };
    const { container } = render(<ChainTagLedgerPanel />);
    await new Promise(r => setTimeout(r, 10));
    expect(container.firstChild).toBeNull();
  });
});
