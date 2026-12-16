// KitStatsKpiGrid — 4-Up Tactical Hero Sparkline Telemetry Strip + rolling
// metrics grid, fed exclusively by REAL Zustand store state.
// Honesty contract: zero fabricated metrics, NaN sparkline gaps rendered
// cleanly, live J/TH derived strictly from positive power / positive hashrate,
// and truthful 0% DEV FEE / SOVEREIGN indicator backed by live donation state.
import React, { useCallback, useMemo } from 'react';
import { useMinerStore } from '../../store/miner';
import { useDashboardHealth } from '../../hooks/useDashboardHealth';
import { formatHashrateShort } from '../../utils/format';
import { getLiveWallWatts, hasLiveWallPower } from '../../utils/power';
import { glossaryText } from '../../utils/glossary';
import { useFxPulse, useRewardFx } from '../../fx/useRewardFx';
import { Sparkline } from '../common/Sparkline';

function KpiCell({
  label,
  value,
  unit,
  tone,
  accent,
  live,
  tipKey,
  big,
  fxClassName,
}: {
  label: string;
  value: string;
  unit?: string;
  tone?: 'good' | 'bad' | 'warn';
  accent?: boolean;
  live?: boolean;
  tipKey?: string;
  big?: boolean;
  fxClassName?: string;
}) {
  return (
    <div
      className={`kpi-card dcfx-contained ${accent ? 'accent' : ''} ${fxClassName ?? ''}`}
      data-tip={tipKey ? glossaryText(tipKey) : undefined}
      data-tooltip={tipKey ? glossaryText(tipKey) : undefined}
    >
      <div className="kpi-label">{label}</div>
      <div
        className={`kpi-value ${tone ?? ''} ${accent ? 'accent' : ''}`}
        style={big ? { fontSize: '1.2rem' } : undefined}
      >
        {live && <span className="live-dot" aria-hidden="true" />}
        {value}
        {unit && <span className="unit">{unit}</span>}
      </div>
      <span className="dcfx-kpi-underline" aria-hidden="true" />
    </div>
  );
}

function powerProvenanceBadge(source?: string): string {
  const s = (source ?? '').toLowerCase();
  if (s.includes('pmbus')) return 'PSU-PMBUS';
  if (s.includes('adc')) return 'ADC-LIVE';
  if (s.includes('calibrated')) return 'CALIBRATED';
  if (s.includes('live')) return 'LIVE';
  if (s) return 'EST';
  return 'N/A';
}

export function KitStatsKpiGrid() {
  const status = useMinerStore(s => s.status);
  const stats = useMinerStore(s => s.stats);
  const settings = useMinerStore(s => s.settings);
  const hashrateHistory = useMinerStore(s => s.hashrateHistory);
  const powerHistory = useMinerStore(s => s.powerHistory);
  const tempHistory = useMinerStore(s => s.tempHistory);
  const health = useDashboardHealth();

  const hasStatus = status != null;
  const live = health.hasFreshTelemetry;
  const hashrate = status?.hashrate_ghs ?? 0;
  const accepted = status?.accepted ?? 0;
  const rejected = status?.rejected ?? 0;
  const total = accepted + rejected;
  const rejectRate = total > 0 ? (rejected / total) * 100 : 0;

  const { hr1m, hr15m, hr24h } = useMemo(() => {
    const now = Date.now() / 1000;
    const avg = (secs: number) => {
      const cut = now - secs;
      const pts = hashrateHistory.filter(p => p.time >= cut);
      if (pts.length === 0) return hashrate;
      return pts.reduce((s, p) => s + p.value, 0) / pts.length;
    };
    return { hr1m: avg(60), hr15m: avg(900), hr24h: avg(86400) };
  }, [hashrateHistory, hashrate]);

  const fLive = formatHashrateShort(hashrate);
  const f1m = formatHashrateShort(hr1m);
  const f15m = formatHashrateShort(hr15m);
  const f24h = formatHashrateShort(hr24h);

  const wallWatts = getLiveWallWatts(status?.power);
  const hasPower = hasStatus && wallWatts > 0;
  const powerProv = hasLiveWallPower(status?.power) ? powerProvenanceBadge(status?.power?.source) : 'UNMEASURED';
  const budgetW = settings.powerBudgetWatts ?? 0;
  const budgetPct = budgetW > 0 && hasPower ? Math.min(100, Math.round((wallWatts / budgetW) * 100)) : null;

  const hashrateThs = hashrate / 1000;
  const liveJth = hasPower && hashrateThs > 0 ? wallWatts / hashrateThs : null;

  const chainTemps = (status?.chains ?? []).map(c => c.temp_c).filter(t => Number.isFinite(t) && t > 0);
  const maxTempC = chainTemps.length > 0 ? Math.max(...chainTemps) : null;
  const fanPwm = status?.fans?.pwm ?? null;
  const fanRpm = status?.fans?.rpm ?? null;
  const thermalClass = maxTempC == null
    ? 'hero-kpi-tile--thermal'
    : maxTempC >= 75
      ? 'hero-kpi-tile--danger'
      : maxTempC >= 65
        ? 'hero-kpi-tile--warn'
        : 'hero-kpi-tile--thermal';

  // Sparkline series from real ring buffers (NaN preserved honestly)
  const hrSeries = useMemo(() => hashrateHistory.slice(-40).map(p => p.value), [hashrateHistory]);
  const powerSeries = useMemo(() => powerHistory.slice(-40).map(p => p.value), [powerHistory]);
  const tempSeries = useMemo(() => tempHistory.slice(-40).map(p => p.value), [tempHistory]);
  const effSeries = useMemo(() => {
    if (!hasLiveWallPower(status?.power)) return [];
    const len = Math.min(hashrateHistory.length, powerHistory.length);
    if (len < 2) return [];
    const hrSlice = hashrateHistory.slice(-40);
    const pwSlice = powerHistory.slice(-40);
    const n = Math.min(hrSlice.length, pwSlice.length);
    const out: number[] = [];
    for (let i = 0; i < n; i++) {
      const th = hrSlice[i].value / 1000;
      const pw = pwSlice[i].value;
      out.push(th > 0 && pw > 0 ? pw / th : Number.NaN);
    }
    return out;
  }, [hashrateHistory, powerHistory, status?.power]);

  const isDonating = Boolean(status?.pool?.donating);

  const poolStatus = (status?.pool?.status ?? '').toLowerCase();
  const poolConnected = poolStatus === 'connected' || poolStatus === 'active'
    || poolStatus === 'alive' || poolStatus === 'donating';
  const poolDisplay = !hasStatus || !health.hasRecentTelemetry
    ? 'Offline'
    : poolConnected
      ? 'Connected'
      : poolStatus === 'disconnected' || poolStatus === 'dead'
        ? 'Disconnected'
        : 'Waiting';

  const chainCount = stats?.chains?.length ?? status?.chains?.length ?? 0;
  const activeChains = (stats?.chains ?? status?.chains ?? [])
    .filter(c => (c.status ?? '').toLowerCase() === 'active').length;
  const tunerDisplay = !hasStatus || !health.hasRecentTelemetry
    ? 'Offline'
    : !live
      ? 'Standby'
      : chainCount > 0 && activeChains === chainCount
        ? 'Stable'
        : chainCount > 0
          ? `${activeChains}/${chainCount}`
          : 'Init';

  const [acceptedFx, pulseAccepted] = useFxPulse(650);
  const [rejectedFx, pulseRejected] = useFxPulse(450);

  useRewardFx(useCallback((event) => {
    if (event.intensity <= 0) return;
    if (event.kind === 'share-accepted') {
      pulseAccepted();
    } else if (event.kind === 'share-rejected') {
      pulseRejected();
    }
  }, [pulseAccepted, pulseRejected]));

  return (
    <div className="section" data-testid="kit-stats-kpi-grid">
      <div className="hero-kpi-wrap">
        <div className="hero-kpi-meta">
          <div className="section-title" style={{ marginBottom: 0 }}>
            Live Telemetry <span className="small-tag">4-up hero + rolling windows</span>
          </div>
          <span
            className={`sovereign-fee-pill ${isDonating ? 'is-donating' : ''}`}
            data-testid="sovereign-fee-pill"
          >
            {isDonating ? 'VOLUNTARY DONATION ACTIVE' : '0% DEV FEE · SOVEREIGN'}
          </span>
        </div>

        {/* 4-Up Tactical Hero Sparkline Strip */}
        <div className="hero-kpi-grid" data-testid="hero-sparkline-strip">
          <div className="hero-kpi-tile" data-tooltip={glossaryText('hashrate_local_vs_pool')}>
            <div className="hero-kpi-head">
              <span className="hero-kpi-label">Hashrate</span>
              <span className="hero-kpi-badge">{live ? 'LIVE' : 'IDLE'}</span>
            </div>
            <div className="hero-kpi-val" style={{ color: 'var(--accent)' }}>
              <span>{hasStatus ? fLive.value : '—'}</span>
              {hasStatus && <span className="hero-kpi-unit">{fLive.unit}</span>}
            </div>
            <div className="hero-kpi-sub">
              <span>1m {hasStatus ? `${f1m.value}${f1m.unit}` : '—'}</span>
              <span>15m {hasStatus ? `${f15m.value}${f15m.unit}` : '—'}</span>
            </div>
            <Sparkline data={hrSeries} width={180} height={28} color="var(--accent, #FAA500)" className="sparkline-svg" />
          </div>

          <div className="hero-kpi-tile hero-kpi-tile--power" data-tooltip={glossaryText('power_budget')}>
            <div className="hero-kpi-head">
              <span className="hero-kpi-label">Wall Power</span>
              <span className="hero-kpi-badge">{powerProv}</span>
            </div>
            <div className="hero-kpi-val">
              <span>{hasPower ? Math.round(wallWatts).toLocaleString() : '—'}</span>
              <span className="hero-kpi-unit">W</span>
            </div>
            {budgetPct != null ? (
              <>
                <div className="hero-kpi-sub">
                  <span>{Math.round(wallWatts)} / {budgetW} W</span>
                  <span>{budgetPct}% cap</span>
                </div>
                <div className="hero-kpi-gauge" aria-hidden="true">
                  <div className="hero-kpi-gauge-fill" style={{ width: `${budgetPct}%` }} />
                </div>
              </>
            ) : (
              <div className="hero-kpi-sub">
                <span>{status?.power?.btu_h ? `${Math.round(status.power.btu_h).toLocaleString()} BTU/h` : 'Circuit uncapped'}</span>
              </div>
            )}
            <Sparkline data={hasPower ? powerSeries : []} width={180} height={28} color="var(--accent-deep, #FA6700)" className="sparkline-svg" />
          </div>

          <div className="hero-kpi-tile hero-kpi-tile--eff" data-tooltip={glossaryText('efficiency_jth')}>
            <div className="hero-kpi-head">
              <span className="hero-kpi-label">Efficiency</span>
              <span className="hero-kpi-badge">{liveJth != null ? 'DERIVED' : 'WAIT'}</span>
            </div>
            <div className="hero-kpi-val" style={{ color: 'var(--green)' }}>
              <span>{liveJth != null ? liveJth.toFixed(1) : '—'}</span>
              <span className="hero-kpi-unit">J/TH</span>
            </div>
            <div className="hero-kpi-sub">
              <span>{hasPower && hashrateThs > 0 ? `${powerProv} / live TH/s` : 'Awaiting valid W & TH/s'}</span>
            </div>
            <Sparkline data={effSeries} width={180} height={28} color="var(--green, #22C55E)" className="sparkline-svg" />
          </div>

          <div className={`hero-kpi-tile ${thermalClass}`} data-tooltip={glossaryText('temp_die_vs_board')}>
            <div className="hero-kpi-head">
              <span className="hero-kpi-label">Thermal &amp; Cooling</span>
              <span className="hero-kpi-badge">{fanPwm != null ? `PWM ${fanPwm}%` : 'FAN N/A'}</span>
            </div>
            <div className="hero-kpi-val">
              <span>{maxTempC != null ? maxTempC.toFixed(1) : '—'}</span>
              <span className="hero-kpi-unit">°C max</span>
            </div>
            <div className="hero-kpi-sub">
              <span>{fanRpm != null && fanRpm > 0 ? `${fanRpm.toLocaleString()} RPM` : 'Tach idle / N/A'}</span>
              <span>{activeChains}/{chainCount} chains</span>
            </div>
            <Sparkline
              data={tempSeries}
              width={180}
              height={28}
              color={maxTempC != null && maxTempC >= 75 ? 'var(--red, #EF4444)' : maxTempC != null && maxTempC >= 65 ? 'var(--yellow, #EAB308)' : 'var(--cyan, #22D3EE)'}
              className="sparkline-svg"
            />
          </div>
        </div>
      </div>

      {/* Rolling & Share Metrics Strip */}
      <div className="kpi-grid">
        <KpiCell
          label="Rejection rate"
          value={total > 0 ? rejectRate.toFixed(1) : hasStatus ? '0' : '—'}
          unit="%"
          tone={rejectRate > 5 ? 'bad' : rejectRate > 0 ? 'warn' : total > 0 ? 'good' : undefined}
          tipKey="share_rejected"
        />
        <KpiCell
          label="Hashrate 1m"
          value={hasStatus ? f1m.value : '—'}
          unit={hasStatus ? f1m.unit : undefined}
          accent
          tipKey="hashrate_local_vs_pool"
        />
        <KpiCell label="Hashrate 15m" value={hasStatus ? f15m.value : '—'} unit={hasStatus ? f15m.unit : undefined} />
        <KpiCell label="Hashrate 24h" value={hasStatus ? f24h.value : '—'} unit={hasStatus ? f24h.unit : undefined} />
        <KpiCell
          label="Accepted"
          value={hasStatus ? accepted.toLocaleString() : '—'}
          tone={accepted > 0 ? 'good' : undefined}
          tipKey="share_accepted"
          fxClassName={acceptedFx ? 'dcfx-share-flash' : undefined}
        />
        <KpiCell
          label="Rejected total"
          value={hasStatus ? rejected.toLocaleString() : '—'}
          tone={rejected > 0 ? 'warn' : undefined}
          tipKey="share_rejected"
          fxClassName={rejectedFx ? 'dcfx-share-reject' : undefined}
        />
        <KpiCell
          label="Tuner status"
          value={tunerDisplay}
          tone={tunerDisplay === 'Stable' ? 'good' : undefined}
          big
        />
        <KpiCell
          label="Pool status"
          value={poolDisplay}
          tone={poolDisplay === 'Connected' ? 'good' : poolDisplay === 'Offline' || poolDisplay === 'Disconnected' ? 'bad' : 'warn'}
          live={poolDisplay === 'Connected'}
          big
          tipKey="pool_state"
        />
      </div>
    </div>
  );
}
