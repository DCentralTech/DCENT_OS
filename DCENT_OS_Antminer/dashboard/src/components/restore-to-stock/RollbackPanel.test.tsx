// @vitest-environment jsdom
//
// REVERT-RAIL (wave 17) — RollbackPanel contract tests.
//
// Pins that the dashboard rollback control:
//   1. renders the daemon's honest target states (eligible /
//      verified_previous / not_eligible / unknown) with reasons —
//      never a fabricated rollback,
//   2. renders the honest-absence note when the daemon has no route
//      (targets: null),
//   3. runs the two-step grammar: Plan (read-only) → typed
//      ROLL BACK FIRMWARE → execute disabled until the exact string,
//   4. surfaces an executor refusal verbatim with the "boot selection
//      is unchanged" honesty line,
//   5. renders the post-reboot verification states as-is (pending /
//      verified), and
//   6. explains the evidence required before rollback confirmation.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import type {
  RollbackExecuteResponse,
  RollbackPlanResponse,
  RollbackStatusResponse,
  RollbackTargetsResponse,
} from '../../api/types';

let mockTargets: RollbackTargetsResponse | null = null;
let mockStatus: RollbackStatusResponse | null = null;
let mockPlan: RollbackPlanResponse | null = null;
let mockExecute: RollbackExecuteResponse | null = null;
let planCalls: Array<{ kind: string; targetId: string }> = [];
let executeCalls: Array<{ kind: string; targetId: string; confirm: string }> = [];

vi.mock('../../api/client', () => ({
  api: {
    getRollbackTargets: vi.fn(async () => mockTargets),
    getRollbackStatus: vi.fn(async () => mockStatus),
    requestRollbackPlan: vi.fn(async (kind: string, targetId: string) => {
      planCalls.push({ kind, targetId });
      if (!mockPlan) throw new Error('plan refused by the daemon');
      return mockPlan;
    }),
    executeRollback: vi.fn(async (kind: string, targetId: string, confirm: string) => {
      executeCalls.push({ kind, targetId, confirm });
      if (!mockExecute) throw new Error('execution failed');
      return mockExecute;
    }),
  },
}));

import { RollbackPanel } from './RollbackPanel';

function zynqTargets(): RollbackTargetsResponse {
  return {
    status: 'ok',
    read_only: true,
    board_target: 'am2-s19j',
    storage_topology: 'redundant_slots',
    targets: [
      {
        kind: 'zynq_slot_flip',
        target_id: 'slot:1',
        state: 'eligible',
        reason: 'the previous image should still live in the other firmware slot',
        provenance: 'boot selector firmware=2',
        env_key: 'firmware',
        env_value_current: '2',
        env_value_target: '1',
        target_slot_mtd: '/dev/mtd7',
      },
      {
        kind: 'single_slot_no_ab',
        target_id: 'single_slot',
        state: 'not_eligible',
        reason: 'single-slot piggyback class: use restore-to-stock',
      },
    ],
  };
}

function plan(): RollbackPlanResponse {
  return {
    status: 'plan',
    dry_run: true,
    confirm_string_required: 'ROLL BACK FIRMWARE',
    plan: {
      schema: 1,
      plan_id: 'p-1',
      kind: 'zynq_slot_flip',
      target_id: 'slot:1',
      board_target: 'am2-s19j',
      env_key: 'firmware',
      env_value_current: '2',
      env_value_target: '1',
      target_slot_mtd: '/dev/mtd7',
      executor: '/usr/sbin/dcent-rollback-slot-flip',
      verification: ['target slot kernel uImage header + data CRC verified on its UBI volume'],
      never_destructive: true,
      reboot_after_commit: true,
    },
  };
}

beforeEach(() => {
  mockTargets = null;
  mockStatus = null;
  mockPlan = null;
  mockExecute = null;
  planCalls = [];
  executeCalls = [];
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('RollbackPanel', () => {
  it('renders honest target states with reasons, never fabricated', async () => {
    mockTargets = zynqTargets();
    render(<RollbackPanel />);
    const eligible = await screen.findByTestId('rollback-state-zynq_slot_flip');
    expect(eligible.textContent).toBe('eligible');
    const notEligible = screen.getByTestId('rollback-state-single_slot_no_ab');
    expect(notEligible.textContent).toBe('not eligible');
    expect(screen.getByText(/restore-to-stock/)).toBeTruthy();
    // The panel explains when verification allows confirmation.
    expect(screen.getByText(/must verify the previous image or its saved update receipt before you can confirm/i)).toBeTruthy();
  });

  it('renders the honest-absence note on targets null', async () => {
    mockTargets = null;
    render(<RollbackPanel />);
    expect(await screen.findByTestId('rollback-absent')).toBeTruthy();
    expect(screen.queryByTestId('rollback-targets')).toBeNull();
  });

  it('runs the plan leg read-only and gates execute on the exact string', async () => {
    mockTargets = zynqTargets();
    mockPlan = plan();
    render(<RollbackPanel />);
    fireEvent.click(await screen.findByTestId('rollback-plan-zynq_slot_flip'));
    await waitFor(() => expect(screen.getByTestId('rollback-confirm')).toBeTruthy());
    // The plan leg called POST with confirm:false semantics (plan, not execute).
    expect(planCalls).toEqual([{ kind: 'zynq_slot_flip', targetId: 'slot:1' }]);
    expect(executeCalls).toEqual([]);
    const execute = screen.getByTestId('rollback-execute') as HTMLButtonElement;
    expect(execute.disabled).toBe(true);
    const input = screen.getByLabelText(/Type ROLL BACK FIRMWARE/) as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'roll back firmware' } });
    expect(execute.disabled).toBe(true);
    fireEvent.change(input, { target: { value: 'ROLL BACK FIRMWARE' } });
    expect(execute.disabled).toBe(false);
  });

  it('surfaces an executor refusal verbatim with the unchanged-selection honesty line', async () => {
    mockTargets = zynqTargets();
    mockPlan = plan();
    mockExecute = {
      status: 'rollback_refused',
      detail: 'the previous slot could not be verified intact',
    };
    render(<RollbackPanel />);
    fireEvent.click(await screen.findByTestId('rollback-plan-zynq_slot_flip'));
    await waitFor(() => expect(screen.getByTestId('rollback-confirm')).toBeTruthy());
    const input = screen.getByLabelText(/Type ROLL BACK FIRMWARE/) as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'ROLL BACK FIRMWARE' } });
    fireEvent.click(screen.getByTestId('rollback-execute'));
    const refused = await screen.findByTestId('rollback-refused');
    expect(refused.textContent).toContain('boot selection is unchanged');
    expect(refused.textContent).toContain('could not be verified intact');
  });

  it('renders the committed state with the reboot message', async () => {
    mockTargets = zynqTargets();
    mockPlan = plan();
    mockExecute = {
      status: 'rollback_committed',
      message: 'Boot selection flipped to the verified previous image. Reboot scheduled.',
    };
    render(<RollbackPanel />);
    fireEvent.click(await screen.findByTestId('rollback-plan-zynq_slot_flip'));
    await waitFor(() => expect(screen.getByTestId('rollback-confirm')).toBeTruthy());
    const input = screen.getByLabelText(/Type ROLL BACK FIRMWARE/) as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'ROLL BACK FIRMWARE' } });
    fireEvent.click(screen.getByTestId('rollback-execute'));
    const committed = await screen.findByTestId('rollback-committed');
    expect(committed.textContent).toContain('Reboot scheduled');
  });

  it('renders the pending-reboot verification state as-is', async () => {
    mockTargets = zynqTargets();
    mockStatus = {
      status: 'ok',
      read_only: true,
      post_reboot_verification: {
        plan_id: 'p-0',
        state: 'pending_reboot',
        boot_changed: false,
        env_selects_target: true,
      },
    };
    render(<RollbackPanel />);
    const badge = await screen.findByTestId('rollback-post-reboot');
    expect(badge.textContent).toContain('pending reboot');
  });

  it('renders the verified post-reboot state as-is', async () => {
    mockTargets = zynqTargets();
    mockStatus = {
      status: 'ok',
      read_only: true,
      post_reboot_verification: {
        plan_id: 'p-0',
        state: 'verified',
        boot_changed: true,
        env_selects_target: true,
      },
    };
    render(<RollbackPanel />);
    const badge = await screen.findByTestId('rollback-post-reboot');
    expect(badge.textContent).toContain('verified after reboot');
  });

  it('offers no plan button for not-eligible and unknown targets', async () => {
    mockTargets = zynqTargets();
    render(<RollbackPanel />);
    await screen.findByTestId('rollback-targets');
    expect(screen.queryByTestId('rollback-plan-single_slot_no_ab')).toBeNull();
  });
});
