/**
 * Chain-observability lane (wave 12) — §9.6 chain-tag ledger panel.
 *
 * Sibling of `ChainPresencePanel` (wave-55a): polls
 * `/api/chains/info` every 10 s and renders the live chain-tag ledger —
 * per-path tag-derivation counters (how work bodies were tagged,
 * degraded, or refused) and the returned-nonce cross-check verdicts
 * (matched / cross-chain mismatch / impossible chain).
 *
 * Honesty contract (mirrors the daemon route + operator doc):
 *   • The mismatch counter is HW-error-class ACCOUNTING — diagnostics,
 *     NEVER a share gate (full-header validation stays the sole gate).
 *     The panel renders it as an amber diagnostic, not a failure.
 *   • `ledger: null` (older daemon / unbound Track-1 passthrough /
 *     management-only boot) renders NOTHING — no fabricated zeros.
 *   • Stale data (> 2 poll intervals or a failed tick) is badged, so a
 *     frozen readout can never pass as live (same rule as the presence
 *     panel).
 */

import { useEffect, useRef, useState } from 'react';
import { api } from '../../api/client';
import type { ChainTagLedgerInfoResponse } from '../../api/types';

const POLL_INTERVAL_MS = 10_000;
const STALE_AFTER_MS = POLL_INTERVAL_MS * 2;

interface ChainTagLedgerState {
  data: ChainTagLedgerInfoResponse | null;
  lastSuccessTs: number | null;
  lastTickFailed: boolean;
}

function useChainTagLedger(): ChainTagLedgerState & { stale: boolean; staleForSec: number | null } {
  const [data, setData] = useState<ChainTagLedgerInfoResponse | null>(null);
  const [lastSuccessTs, setLastSuccessTs] = useState<number | null>(null);
  const [lastTickFailed, setLastTickFailed] = useState(false);
  const [, setNowTick] = useState(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const tick = async () => {
      try {
        const next = await api.getChainTagLedgerInfo();
        if (!mountedRef.current) return;
        setData(next);
        setLastSuccessTs(Date.now());
        setLastTickFailed(false);
      } catch {
        // A real failure (404/501 map to null upstream): keep last-known
        // data but flag the tick so staleness is visible.
        if (mountedRef.current) setLastTickFailed(true);
      }
    };
    void tick();
    const timer = setInterval(tick, POLL_INTERVAL_MS);
    const ager = setInterval(() => {
      if (mountedRef.current) setNowTick(n => n + 1);
    }, POLL_INTERVAL_MS);
    return () => {
      mountedRef.current = false;
      clearInterval(timer);
      clearInterval(ager);
    };
  }, []);

  const ageMs = lastSuccessTs == null ? null : Date.now() - lastSuccessTs;
  const stale = lastTickFailed || ageMs == null || ageMs > STALE_AFTER_MS;
  const staleForSec = ageMs == null ? null : Math.round(ageMs / 1000);
  return { data, lastSuccessTs, lastTickFailed, stale, staleForSec };
}

function pillTone(kind: 'ok' | 'warn' | 'dim'): { fg: string; bg: string; border: string } {
  if (kind === 'ok') {
    return {
      fg: 'var(--green, #2DD4A0)',
      bg: 'rgba(45, 212, 160, 0.10)',
      border: 'rgba(45, 212, 160, 0.32)',
    };
  }
  if (kind === 'warn') {
    return {
      fg: 'var(--amber, #F59E0B)',
      bg: 'rgba(245, 158, 11, 0.10)',
      border: 'rgba(245, 158, 11, 0.36)',
    };
  }
  return {
    fg: 'var(--text-dim, #7C7C86)',
    bg: 'rgba(255,255,255,0.04)',
    border: 'rgba(255,255,255,0.10)',
  };
}

function Pill({
  label,
  value,
  tone,
  title,
}: {
  label: string;
  value: string;
  tone: 'ok' | 'warn' | 'dim';
  title: string;
}) {
  const t = pillTone(tone);
  return (
    <span
      data-pill={label}
      title={title}
      style={{
        display: 'inline-flex',
        gap: 6,
        alignItems: 'center',
        padding: '3px 9px',
        borderRadius: 999,
        background: t.bg,
        border: `1px solid ${t.border}`,
        color: t.fg,
        fontFamily: "'JetBrains Mono', monospace",
        fontSize: '0.72rem',
        fontWeight: 700,
      }}
    >
      <span style={{ fontWeight: 500, opacity: 0.85 }}>{label}</span>
      <span>{value}</span>
    </span>
  );
}

const PATH_LABELS: Record<string, string> = {
  native_multi_uart: 'native multi-UART',
  am2_dual_chain: 'AM2 dual-chain',
};

export function ChainTagLedgerPanel() {
  const { data, stale, staleForSec } = useChainTagLedger();
  // Honest absence: no route (older daemon) or no ledger published yet
  // (unbound passthrough / management-only boot) renders nothing.
  if (!data || !data.ledger) return null;
  const ledger = data.ledger;

  // Only paths with any activity carry a row (a zero row is honest but
  // noise; the absent path is still visible in ledger_line).
  const activePaths = ledger.paths.filter(
    p => p.tagged > 0 || p.not_taggable > 0 || p.refused > 0
  );
  if (activePaths.length === 0 && ledger.checks === 0) return null;

  const matchRate =
    ledger.checks > 0 ? (ledger.matched / ledger.checks) * 100 : null;

  return (
    <section
      aria-label="Chain-tag ledger (nonce tag vs dispatching chain)"
      data-testid="chain-tag-ledger-panel"
      data-stale={stale ? 'true' : 'false'}
      data-mismatched={ledger.mismatched}
      data-source={data.ledger_source ?? ''}
      style={{
        margin: '8px 0',
        padding: '10px 12px',
        border: '1px solid rgba(255,255,255,0.08)',
        borderRadius: 8,
        background: 'rgba(0,0,0,0.18)',
        fontFamily: "'Inter', sans-serif",
      }}
    >
      <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 8, flexWrap: 'wrap' }}>
        <strong style={{ fontSize: '0.82rem', color: 'var(--text, #E8E8E8)' }}>
          Chain-tag ledger
        </strong>
        <span
          data-testid="chain-tag-ledger-line"
          title="One-line cumulative readout (same line the daemon logs each tick)"
          style={{
            fontFamily: "'JetBrains Mono', monospace",
            fontSize: '0.68rem',
            color: 'var(--text-dim, #7C7C86)',
          }}
        >
          {data.ledger_line ?? ''}
        </span>
        {stale && (
          <span
            data-testid="chain-tag-ledger-stale"
            role="status"
            style={{
              marginLeft: 'auto',
              padding: '2px 8px',
              borderRadius: 999,
              background: 'rgba(245, 158, 11, 0.12)',
              border: '1px solid rgba(245, 158, 11, 0.36)',
              color: 'var(--amber, #F59E0B)',
              fontFamily: "'JetBrains Mono', monospace",
              fontSize: '0.68rem',
              fontWeight: 700,
            }}
          >
            stale
            <span style={{ opacity: 0.8, fontWeight: 500 }}>
              {' '}
              · updated {staleForSec == null ? 'no successful update yet' : `${staleForSec}s ago`}
            </span>
          </span>
        )}
      </div>

      {/* RX cross-check verdicts: the mismatch pill is a DIAGNOSTIC
          (HW-error-class accounting), never a share gate. */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
        <Pill
          label="matched"
          value={`${ledger.matched}${matchRate != null ? ` (${matchRate.toFixed(1)}%)` : ''}`}
          tone="ok"
          title="Returned nonces whose chain-tag nibble named the dispatching chain (the in-range stock path)."
        />
        <Pill
          label="mismatch"
          value={String(ledger.mismatched)}
          tone={ledger.mismatched > 0 ? 'warn' : 'dim'}
          title="Nonces whose nibble named another possible chain — HW-error-class accounting diagnostic. NEVER a share gate: full-header validation stays the sole gate."
        />
        <Pill
          label="impossible"
          value={String(ledger.out_of_range)}
          tone={ledger.out_of_range > 0 ? 'warn' : 'dim'}
          title="Nonces whose nibble named an impossible chain (>= 4) — the stock error bin."
        />
        <Pill
          label="checks"
          value={String(ledger.checks)}
          tone="dim"
          title="Returned-nonce tags cross-checked against the dispatching slot (grows only after tagged work reached the wire)."
        />
      </div>

      {/* Per-path producer decisions. */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {activePaths.map(p => (
          <Pill
            key={p.path}
            label={PATH_LABELS[p.path] ?? p.path}
            value={`tagged ${p.tagged} (slot0 ${p.slot0_degenerate}, verbatim ${p.not_taggable}, refused ${p.refused})`}
            tone={p.refused > 0 ? 'warn' : 'dim'}
            title={`Per-path §9.6 decisions: ${p.tagged} tagged bodies (slot 0 degenerate ${p.slot0_degenerate} — byte-identical to the proven zero-fill broadcast), ${p.not_taggable} verbatim (control/foreign bodies), ${p.refused} fail-closed refusals. Per-slot: [${p.tagged_by_slot.join(', ')}].`}
          />
        ))}
      </div>
    </section>
  );
}
