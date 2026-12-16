/**
 * Previous-firmware rollback panel.
 *
 * VNish ships a menu rollback; this is DCENT_OS's equally effortless,
 * equally safe way back, mounted on the danger-zone page as the FIRST
 * (and safest) option — go back before you go nuclear (restore-to-stock).
 *
 * Honesty contract (mirrors the daemon route + REVERT-RAIL.md):
 *   • Target states are the daemon's honest vocabulary: eligible /
 *     not-eligible / verified-previous / unknown. The panel never
 *     fabricates a rollback the device cannot prove.
 *   • `targets: null` (older daemon without the route) renders the
 *     honest-absence note — no fabricated panel.
 *   • The confirm flow is the two-step grammar: Plan (read-only) →
 *     type `ROLL BACK FIRMWARE` → Execute. A refused executor surfaces
 *     its reason verbatim; the boot selection only changes on a
 *     committed, verified readback.
 *   • Post-reboot verification states (verified / pending_reboot /
 *     env_mismatch) render as-is — a reboot alone is never claimed as
 *     a mining or accepted-share proof.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../../api/client';
import type {
  RollbackExecuteResponse,
  RollbackPlanResponse,
  RollbackStatusResponse,
  RollbackTargetInfo,
  RollbackTargetsResponse,
} from '../../api/types';

const CONFIRM_STRING = 'ROLL BACK FIRMWARE';

type Phase = 'idle' | 'planning' | 'planned' | 'executing' | 'committed' | 'refused' | 'error';

interface PanelState {
  phase: Phase;
  detail: string | null;
  plan: RollbackPlanResponse['plan'] | null;
  executionMessage: string | null;
}

function stateTone(state: string): { label: string; color: string } {
  switch (state) {
    case 'verified_previous':
      return { label: 'verified previous', color: 'var(--green, #2DD4A0)' };
    case 'eligible':
      return { label: 'eligible', color: 'var(--amber, #F59E0B)' };
    case 'not_eligible':
      return { label: 'not eligible', color: 'var(--text-dim, #7C7C86)' };
    default:
      return { label: 'unknown', color: 'var(--text-dim, #7C7C86)' };
  }
}

function kindLabel(kind: string): string {
  if (kind === 'zynq_slot_flip') return 'Previous firmware slot (A/B flip)';
  if (kind === 'am2_native_env_replay') return 'Previous native boot tuple (recorded receipt)';
  if (kind === 'media_swap_back') return 'External-media class (swap-back)';
  if (kind === 'single_slot_no_ab') return 'Single-slot class (no A/B)';
  return kind;
}

export function RollbackPanel() {
  const [targets, setTargets] = useState<RollbackTargetsResponse | null>(null);
  const [targetsError, setTargetsError] = useState<string | null>(null);
  const [selected, setSelected] = useState<RollbackTargetInfo | null>(null);
  const [confirmation, setConfirmation] = useState('');
  const [status, setStatus] = useState<RollbackStatusResponse | null>(null);
  const [state, setState] = useState<PanelState>({
    phase: 'idle', detail: null, plan: null, executionMessage: null,
  });
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const refresh = async () => {
      try {
        const [t, s] = await Promise.all([api.getRollbackTargets(), api.getRollbackStatus()]);
        if (!mountedRef.current) return;
        setTargets(t && Array.isArray(t.targets) ? t : null);
        setStatus(s && typeof s === 'object' ? s : null);
        setTargetsError(null);
      } catch (err) {
        if (mountedRef.current) {
          setTargetsError(err instanceof Error ? err.message : 'rollback targets unreadable');
        }
      }
    };
    void refresh();
    return () => { mountedRef.current = false; };
  }, []);

  const requestPlan = useCallback(async (target: RollbackTargetInfo) => {
    setSelected(target);
    setConfirmation('');
    setState({ phase: 'planning', detail: null, plan: null, executionMessage: null });
    try {
      const response = await api.requestRollbackPlan(target.kind, target.target_id);
      if (!mountedRef.current) return;
      setState({ phase: 'planned', detail: null, plan: response.plan, executionMessage: null });
    } catch (err) {
      if (!mountedRef.current) return;
      setState({
        phase: 'refused',
        detail: err instanceof Error ? err.message : 'the rollback plan was refused',
        plan: null,
        executionMessage: null,
      });
    }
  }, []);

  const execute = useCallback(async () => {
    if (!selected) return;
    setState(prev => ({ ...prev, phase: 'executing' }));
    try {
      const response: RollbackExecuteResponse = await api.executeRollback(
        selected.kind, selected.target_id, confirmation,
      );
      if (!mountedRef.current) return;
      if (response.status === 'rollback_committed') {
        setState({
          phase: 'committed',
          detail: null,
          plan: response.plan ?? state.plan,
          executionMessage: response.message ?? 'Boot selection flipped; reboot scheduled.',
        });
      } else {
        setState({
          phase: 'refused',
          detail: response.detail ?? response.error ?? 'the device-side executor refused',
          plan: response.plan ?? state.plan,
          executionMessage: null,
        });
      }
    } catch (err) {
      if (!mountedRef.current) return;
      setState({
        phase: 'error',
        detail: err instanceof Error ? err.message : 'rollback execution failed',
        plan: null,
        executionMessage: null,
      });
    }
  }, [confirmation, selected, state.plan]);

  const reset = useCallback(() => {
    setSelected(null);
    setConfirmation('');
    setState({ phase: 'idle', detail: null, plan: null, executionMessage: null });
  }, []);

  const postReboot = status?.post_reboot_verification ?? null;

  return (
    <section className="section" aria-label="Rollback to previous firmware">
      <h3>Go back to the previous firmware</h3>
      <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary, #8b8b9e)', lineHeight: 1.5 }}>
        Review the rollback plan before changing the boot selection. The miner must verify
        the previous image or its saved update receipt before you can confirm.
      </div>

      {postReboot && (
        <p
          data-testid="rollback-post-reboot"
          style={{
            marginTop: 10, fontSize: '0.8rem',
            color: postReboot.state === 'verified' ? 'var(--green, #2DD4A0)'
              : postReboot.state === 'pending_reboot' ? 'var(--amber, #F59E0B)'
                : 'var(--text-dim, #7C7C86)',
          }}
        >
          Last rollback: {postReboot.state === 'verified'
            ? 'verified after reboot (boot selection + new boot observed)'
            : postReboot.state === 'pending_reboot'
              ? 'committed — pending reboot'
              : postReboot.state === 'env_mismatch'
                ? 'environment mismatch after commit — inspect before retrying'
                : postReboot.state}
        </p>
      )}

      {targetsError && <p role="alert" style={{ color: 'var(--red, #EF4444)', fontSize: '0.8rem' }}>
        {targetsError}
      </p>}

      {targets === null && !targetsError && (
        <p data-testid="rollback-absent" style={{ fontSize: '0.8rem', color: 'var(--text-dim, #7C7C86)' }}>
          Rollback rail not available on this daemon version.
        </p>
      )}

      {targets && (
        <ul data-testid="rollback-targets" style={{ listStyle: 'none', padding: 0, marginTop: 10 }}>
          {targets.targets.map(target => {
            const tone = stateTone(target.state);
            return (
              <li
                key={`${target.kind}:${target.target_id}`}
                style={{
                  display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap',
                  padding: '8px 10px', marginTop: 6,
                  border: '1px solid rgba(255,255,255,0.08)', borderRadius: 8,
                }}
              >
                <span style={{ minWidth: 210, fontSize: '0.82rem' }}>
                  {kindLabel(target.kind)}
                </span>
                <span
                  data-testid={`rollback-state-${target.kind}`}
                  style={{ fontSize: '0.72rem', color: tone.color, textTransform: 'uppercase', letterSpacing: '0.05em' }}
                >
                  {tone.label}
                </span>
                <span style={{ flex: 1, fontSize: '0.75rem', color: 'var(--text-dim, #7C7C86)' }}>
                  {target.reason ?? target.provenance ?? ''}
                </span>
                {(target.state === 'eligible' || target.state === 'verified_previous') && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void requestPlan(target)}
                    disabled={state.phase === 'executing' || state.phase === 'planning'}
                    data-testid={`rollback-plan-${target.kind}`}
                  >
                    Plan rollback
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}

      {selected && (
        <div
          data-testid="rollback-confirm"
          style={{
            marginTop: 12, padding: 14, borderRadius: 8,
            border: '1px solid rgba(245,158,11,0.35)', background: 'rgba(245,158,11,0.05)',
          }}
        >
          <div style={{ fontSize: '0.82rem', fontWeight: 700 }}>
            Rollback plan — {kindLabel(selected.kind)}
          </div>
          {state.phase === 'planning' && <p style={{ fontSize: '0.8rem' }}>Building plan…</p>}
          {state.plan && (
            <ul style={{ fontSize: '0.78rem', color: 'var(--text-secondary, #8b8b9e)', paddingLeft: 18, marginTop: 6 }}>
              {state.plan.env_key && (
                <li>
                  Boot selector <code>{state.plan.env_key}</code>:{' '}
                  <code>{state.plan.env_value_current}</code> → <code>{state.plan.env_value_target}</code>
                  {state.plan.target_slot_mtd ? ` (${state.plan.target_slot_mtd})` : ''}
                </li>
              )}
              {(state.plan.verification ?? []).map(step => <li key={step}>{step}</li>)}
              <li>Executor: <code>{state.plan.executor}</code> (device-side, locked discipline)</li>
              <li>Reboots after commit: {state.plan.reboot_after_commit ? 'yes (scheduled)' : 'no'}</li>
            </ul>
          )}
          {state.phase === 'planned' && (
            <>
              <label htmlFor="rollback-confirmation" style={{ display: 'block', marginTop: 10, fontSize: '0.8rem' }}>
                Type {CONFIRM_STRING}
              </label>
              <input
                id="rollback-confirmation"
                value={confirmation}
                autoComplete="off"
                onChange={event => setConfirmation(event.target.value)}
                disabled={state.phase !== 'planned'}
                style={{ marginTop: 4 }}
              />
              <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void execute()}
                  disabled={confirmation !== CONFIRM_STRING}
                  data-testid="rollback-execute"
                >
                  Roll back firmware
                </button>
                <button type="button" className="btn" onClick={reset}>Cancel</button>
              </div>
            </>
          )}
          {state.phase === 'executing' && <p style={{ fontSize: '0.8rem' }}>Executing — verifying previous image…</p>}
          {state.phase === 'committed' && (
            <p role="status" style={{ fontSize: '0.8rem', color: 'var(--green, #2DD4A0)' }} data-testid="rollback-committed">
              {state.executionMessage}
            </p>
          )}
          {(state.phase === 'refused' || state.phase === 'error') && (
            <p role="alert" style={{ fontSize: '0.8rem', color: 'var(--red, #EF4444)' }} data-testid="rollback-refused">
              {state.phase === 'refused'
                ? `Refused — the boot selection is unchanged. ${state.detail ?? ''}`
                : state.detail}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
