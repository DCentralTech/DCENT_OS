import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useMinerStore } from '../../store/miner';
import { api } from '../../api/client';
import type {
  ChainHistoryPoint,
  ChainHistoryResponse,
} from '../../api/types';
import { useTranslation } from '../../i18n/i18n';
import { SvgChart, ChartSeries } from '../common/SvgChart';
import { boardName, boardDescriptor } from '../../utils/boardLabel';
import { glossaryText } from '../../utils/glossary';

/**
 *  H5 (R3 §2.4) — "Hashboards": per-board hashrate / temp / error
 * history with time windows, hydrated from the POLLED
 * `GET /api/metrics/chain-history` route (`dcentos.chain-history/v1`).
 *
 * POLLED, not WebSocket: the dataset is a 10 s-cadence RAM ring, so a WS
 * push buys nothing and costs backpressure (R3's explicit call); the
 * wsManager REST-fallback resilience story already covers transport loss.
 *
 * Honesty laws carried through time:
 *   * `derived_topline_split` hashrate points render DASHED with an
 *     "estimated split of topline" caption (same styling law as the live
 *     strip's D-1 projection).
 *   * `soc_die_fallback` temp segments render DASHED; when ALL of a
 *     board's points are fallback, one P3-35(b) shared-sensor caption.
 *   * NULL temps (silent board sensor) leave an honest gap and an
 *     explicit "unavailable" label — NEVER a fabricated 0 °C series.
 *   * Errors render as per-window DELTAS (errors/min), not the monotonic
 *     counter (a line that only goes up says nothing).
 *   * Fans are per-DEVICE (chassis), honestly labeled; no per-board fan
 *     mapping exists on any platform today.
 *   * The horizon is a SESSION WINDOW (RAM ring, cleared on reboot).
 */

const HASHRATE_COLOR = 'var(--accent, #FAA500)';
const HASHRATE_EST_COLOR = 'var(--accent-light, #6CB4FF)';
const TEMP_COLOR = 'var(--red, #FF6B6B)';
const ERRORS_COLOR = 'var(--yellow, #F5C64F)';
const FAN_COLOR = 'var(--green, #2DD4A0)';

/** Poll cadence matches the fast-tier sample cadence (10 s). */
const CHAIN_HISTORY_POLL_MS = 10_000;

const WINDOW_OPTIONS = ['10m', '1h', '2h', '48h'] as const;
export type ChainHistoryWindowKey = (typeof WINDOW_OPTIONS)[number];

type ChartPoint = { time: number; value: number };

export interface BoardSeries {
  /** Measured per-chain hashrate points (GH/s). */
  hashrateMeasured: ChartPoint[];
  /** `derived_topline_split` estimate points (GH/s) — render dashed. */
  hashrateEstimated: ChartPoint[];
  /** Real board-sensor temp points (°C). */
  tempBoard: ChartPoint[];
  /** Die-fallback temp points (°C) — render dashed. */
  tempDie: ChartPoint[];
  /** True when every point carries a null temp (silent sensors). */
  allTempsNull: boolean;
  /** True when every non-null temp is a die fallback. */
  allTempsFallback: boolean;
  /** Any non-null temp at all. */
  anyTemp: boolean;
  /** Errors/min deltas (counter reset clamps to 0). */
  errorsPerMinute: ChartPoint[];
}

/**
 * Build the per-board chart series from raw history points. Pure — pinned
 * by tests (nulls law, provenance split, delta math).
 */
export function buildBoardSeries(points: ChainHistoryPoint[]): BoardSeries {
  const hashrateMeasured: ChartPoint[] = [];
  const hashrateEstimated: ChartPoint[] = [];
  const tempBoard: ChartPoint[] = [];
  const tempDie: ChartPoint[] = [];
  let anyTemp = false;
  let anyNullTemp = false;
  let anyNonFallbackTemp = false;

  for (const p of points) {
    const t = p.timestamp_ms / 1000;
    if (p.hashrate_source === 'derived_topline_split') {
      if (Number.isFinite(p.hashrate_ghs) && p.hashrate_ghs >= 0) {
        hashrateEstimated.push({ time: t, value: p.hashrate_ghs });
      }
    } else if (Number.isFinite(p.hashrate_ghs) && p.hashrate_ghs >= 0) {
      hashrateMeasured.push({ time: t, value: p.hashrate_ghs });
    }
    // NULLS-NEVER-ZEROS: a null temp contributes to NO series — an honest
    // gap, never a fabricated 0 °C point.
    if (p.temp_c != null && Number.isFinite(p.temp_c)) {
      anyTemp = true;
      if (p.temp_source === 'soc_die_fallback') {
        tempDie.push({ time: t, value: p.temp_c });
      } else {
        anyNonFallbackTemp = true;
        tempBoard.push({ time: t, value: p.temp_c });
      }
    } else {
      anyNullTemp = true;
    }
  }

  // Errors: render the per-window DELTA (errors/min) between consecutive
  // samples. A counter reset (reboot) clamps to 0 via max(0, ...).
  const errorsPerMinute: ChartPoint[] = [];
  for (let i = 1; i < points.length; i += 1) {
    const prev = points[i - 1];
    const cur = points[i];
    const dtMin = (cur.timestamp_ms - prev.timestamp_ms) / 60_000;
    if (dtMin <= 0) continue;
    const dErr = Math.max(0, cur.errors - prev.errors);
    errorsPerMinute.push({ time: cur.timestamp_ms / 1000, value: dErr / dtMin });
  }

  return {
    hashrateMeasured,
    hashrateEstimated,
    tempBoard,
    tempDie,
    allTempsNull: !anyTemp && anyNullTemp,
    allTempsFallback: anyTemp && !anyNonFallbackTemp,
    anyTemp,
    errorsPerMinute,
  };
}

export function HashboardsView() {
  const { t } = useTranslation();
  const chains = useMinerStore(s => s.status?.chains ?? []);
  const [windowKey, setWindowKey] = useState<ChainHistoryWindowKey>('1h');
  const [history, setHistory] = useState<ChainHistoryResponse | null>(null);
  const [historyUnavailable, setHistoryUnavailable] = useState(false);
  const [selectedChain, setSelectedChain] = useState<number | null>(null);

  // Poll at the sample cadence. Cancelled polls never touch state.
  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const resp = await api.getChainHistory(windowKey);
        if (cancelled) return;
        if (resp == null) {
          setHistoryUnavailable(true);
          setHistory(null);
        } else {
          setHistoryUnavailable(false);
          setHistory(resp);
        }
      } catch {
        // Transient transport failure: keep the last good response (the
        // SvgChart STALE badge covers staleness honestly).
      }
    };
    poll();
    const id = setInterval(poll, CHAIN_HISTORY_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [windowKey]);

  // Board selector: chain ids from the history response when present (the
  // ring's truth), else the live status chains.
  const boardIds = useMemo(() => {
    if (history && history.chains.length > 0) {
      return history.chains.map(c => c.id);
    }
    return chains.map(c => c.id);
  }, [history, chains]);

  useEffect(() => {
    if (boardIds.length === 0) {
      if (selectedChain !== null) setSelectedChain(null);
      return;
    }
    if (selectedChain == null || !boardIds.includes(selectedChain)) {
      setSelectedChain(boardIds[0]);
    }
  }, [boardIds, selectedChain]);

  const selectedPoints = useMemo(() => {
    if (!history || selectedChain == null) return [];
    return history.chains.find(c => c.id === selectedChain)?.points ?? [];
  }, [history, selectedChain]);

  const series = useMemo(() => buildBoardSeries(selectedPoints), [selectedPoints]);

  const windowLabel = t('hashboards.windowLabel', 'Hashboards history time range');
  const windowDisplay: Record<ChainHistoryWindowKey, string> = {
    '10m': t('hashboards.window.10m', '10m'),
    '1h': t('hashboards.window.1h', '1h'),
    '2h': t('hashboards.window.2h', '2h'),
    '48h': t('hashboards.window.48h', '48h'),
  };

  const hashrateSeries = useMemo<ChartSeries[]>(() => {
    const out: ChartSeries[] = [];
    if (series.hashrateMeasured.length > 0) {
      out.push({
        data: series.hashrateMeasured,
        color: HASHRATE_COLOR,
        label: 'Hashrate (GH/s)',
        yAxis: 'left',
      });
    }
    if (series.hashrateEstimated.length > 0) {
      out.push({
        data: series.hashrateEstimated,
        color: HASHRATE_EST_COLOR,
        label: `${t('hashboards.estimated', 'estimated split of topline')} (GH/s)`,
        dashed: true,
        yAxis: 'left',
      });
    }
    return out;
  }, [series, t]);

  const tempSeries = useMemo<ChartSeries[]>(() => {
    const out: ChartSeries[] = [];
    if (series.tempBoard.length > 0) {
      out.push({
        data: series.tempBoard,
        color: TEMP_COLOR,
        label: 'Temp (°C)',
        dashed: false,
        yAxis: 'left',
      });
    }
    if (series.tempDie.length > 0) {
      out.push({
        data: series.tempDie,
        color: TEMP_COLOR,
        label: `Temp — ${t('hashboards.dieFallback', 'die fallback')} (°C)`,
        dashed: true,
        yAxis: 'left',
      });
    }
    return out;
  }, [series, t]);

  const errorsChartSeries = useMemo<ChartSeries[]>(
    () =>
      series.errorsPerMinute.length > 0
        ? [{
            data: series.errorsPerMinute,
            color: ERRORS_COLOR,
            label: t('hashboards.errors', 'Hardware errors per minute'),
            yAxis: 'left',
          }]
        : [],
    [series, t],
  );

  const fanSeries = useMemo<ChartSeries[]>(() => {
    if (!history) return [];
    const out: ChartSeries[] = [];
    for (const fan of history.fans) {
      const data = fan.points
        .filter(p => Number.isFinite(p.rpm) && p.rpm > 0)
        .map(p => ({ time: p.timestamp_ms / 1000, value: p.rpm }));
      if (data.length > 0) {
        out.push({
          data,
          color: FAN_COLOR,
          label: `${t('hashboards.fanRpm', 'Fan RPM')} ${fan.id}`,
          yAxis: 'left',
        });
      }
    }
    return out;
  }, [history, t]);

  const hasFanTelemetry = (history?.fans.length ?? 0) > 0;

  const onBoardSelect = useCallback(
    (id: number) => setSelectedChain(id),
    [],
  );

  const formatValue = useCallback((value: number) => value.toFixed(1), []);

  return (
    <section className="section" data-testid="hashboards-view">
      <div className="section-title">{t('hashboards.title', 'Hashboards')}</div>
      <p className="muted" style={{ margin: '0 0 10px', fontSize: '0.82rem' }}>
        {t('hashboards.subtitle', 'Per-board hashrate, temperature, error and fan history')}
        {' · '}
        {t('hashboards.sessionWindow', 'Session window — history is RAM-only and clears on reboot.')}
      </p>

      {/* Time-window picker (HashrateChart aria pattern) */}
      <div className="tab-underline time-range-tabs" role="group" aria-label={windowLabel}>
        {WINDOW_OPTIONS.map(option => (
          <button
            key={option}
            type="button"
            className={`time-tab ${windowKey === option ? 'active' : ''}`}
            onClick={() => setWindowKey(option)}
            aria-pressed={windowKey === option}
            aria-label={`Show ${windowDisplay[option]} hashboard history`}
            data-testid={`hashboards-window-${option}`}
          >
            {windowDisplay[option]}
          </button>
        ))}
      </div>

      {historyUnavailable && (
        <p
          className="muted"
          data-testid="hashboards-unavailable"
          style={{ fontSize: '0.82rem' }}
          role="status"
        >
          {t(
            'hashboards.historyUnavailable',
            'Per-board history is unavailable on this daemon (chain-history route missing).',
          )}
        </p>
      )}

      {/* Board selector row */}
      {boardIds.length > 0 && (
        <div
          className="tab-underline"
          role="group"
          aria-label="Hashboard selector"
          data-testid="hashboards-board-selector"
          style={{ margin: '10px 0 14px' }}
        >
          {boardIds.map((id, index) => (
            <button
              key={id}
              type="button"
              className={`time-tab ${selectedChain === id ? 'active' : ''}`}
              onClick={() => onBoardSelect(id)}
              aria-pressed={selectedChain === id}
              aria-label={`Show ${boardName(index)} history`}
              data-testid={`hashboards-board-${id}`}
            >
              {boardName(index)}
              <span
                className="per-chain-strip-id"
                style={{ marginLeft: 6 }}
                title={`Hardware chain id ${id}`}
              >
                {boardDescriptor(index, id)}
              </span>
            </button>
          ))}
        </div>
      )}

      {selectedChain != null && (
        <div className="standard-tuning-surface" data-testid={`hashboards-board-panel-${selectedChain}`}>
          {/* 1. Hashrate history */}
          <div className="section">
            <div className="section-title">{t('hashboards.hashrate', 'Hashrate history')}</div>
            <SvgChart
              series={hashrateSeries}
              height={170}
              formatValue={formatValue}
              emptyText={historyUnavailable ? 'History unavailable' : 'No data yet'}
              summaryText={`Per-board hashrate history, ${windowDisplay[windowKey]} window, ${selectedPoints.length} samples`}
            />
            {series.hashrateEstimated.length > 0 && (
              <p className="muted" style={{ fontSize: '0.75rem', margin: '4px 0 0' }}>
                {t('hashboards.estimated', 'estimated split of topline')}
                {' — '}
                {t(
                  'hashboards.dashedNote',
                  'dashed segments are estimates, not measured per-board values',
                )}
              </p>
            )}
          </div>

          {/* 2. Temperature history — degradation honesty */}
          <div className="section">
            <div className="section-title">{t('hashboards.temp', 'Temperature history')}</div>
            <SvgChart
              series={tempSeries}
              height={170}
              formatValue={formatValue}
              emptyText={historyUnavailable ? 'History unavailable' : 'No data yet'}
              summaryText={`Per-board temperature history, ${windowDisplay[windowKey]} window`}
            />
            {series.allTempsNull && !historyUnavailable && (
              <p
                className="muted"
                data-testid={`hashboards-temp-unavailable-${selectedChain}`}
                style={{ fontSize: '0.75rem', margin: '4px 0 0' }}
                role="status"
              >
                {t(
                  'hashboards.tempUnavailable',
                  'Temperature unavailable on this board — sensors silent, no die proxy. Never shown as zero.',
                )}
              </p>
            )}
            {series.allTempsFallback && (
              <p
                className="muted"
                data-testid={`hashboards-temp-die-note-${selectedChain}`}
                style={{ fontSize: '0.75rem', margin: '4px 0 0' }}
                data-tooltip={glossaryText('temp_die_vs_board')}
              >
                {t(
                  'hashboards.dieFallback',
                  'SoC die-temp fallback (board sensors silent — normal on S9)',
                )}
              </p>
            )}
          </div>

          {/* 3. Errors over time — per-window DELTA, not the monotonic counter */}
          <div className="section">
            <div className="section-title">
              {t('hashboards.errors', 'Hardware errors per minute')}
            </div>
            <SvgChart
              series={errorsChartSeries}
              height={150}
              formatValue={formatValue}
              emptyText={historyUnavailable ? 'History unavailable' : 'No data yet'}
              summaryText={`Per-board hardware-error rate, ${windowDisplay[windowKey]} window. A sharply rising rate is the signal worth checking; judge health by accepted shares.`}
            />
          </div>

          {/* 4. Chassis fan history — per-DEVICE, honestly labeled */}
          <div className="section">
            <div className="section-title">{t('hashboards.fans', 'Chassis fan history')}</div>
            {hasFanTelemetry ? (
              <>
                <SvgChart
                  series={fanSeries}
                  height={150}
                  formatValue={formatValue}
                  emptyText="No data yet"
                  summaryText={`Chassis fan RPM history, ${windowDisplay[windowKey]} window`}
                />
                <p className="muted" style={{ fontSize: '0.75rem', margin: '4px 0 0' }}>
                  {t(
                    'hashboards.fanNote',
                    'Fans are chassis-level on this platform; no per-board fan mapping exists.',
                  )}
                </p>
              </>
            ) : (
              !historyUnavailable && (
                <p className="muted" data-testid="hashboards-no-fans" role="status">
                  {t('hashboards.noFans', 'No fan telemetry')}
                </p>
              )
            )}
          </div>
        </div>
      )}
    </section>
  );
}
