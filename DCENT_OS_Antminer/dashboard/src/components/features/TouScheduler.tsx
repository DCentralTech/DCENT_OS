// TOU (Time-of-Use) Rate Scheduler — Visual weekly grid for electricity rate scheduling

import React, { useState, useCallback, useEffect } from 'react';
import type { RateTier, TouPowerSchedule, TouPowerSlot, TouScheduleBlock } from '../../api/feature-types';
import { api } from '../../api/client';
import { useTranslation } from '../../i18n/i18n';
import { useMinerStore } from '../../store/miner';
import { InfoDot } from '../common/Tooltip';
import { getLiveWallWatts } from '../../utils/power';

const PLANNING_LOAD_WATTS = 1100;
export const MIN_TOU_CAP_WATTS = 200;
export const MAX_TOU_CAP_WATTS = 1800;

/**
 * Matches `dcentrald-autotuner/src/schedule.rs` (`PowerSchedule::validate`):
 * 0 leaves the normal operator target active; otherwise an integer in [200, 1800] W.
 */
export function isValidTouCap(cap: number): boolean {
  return Number.isInteger(cap) && (cap === 0 || (cap >= MIN_TOU_CAP_WATTS && cap <= MAX_TOU_CAP_WATTS));
}

export function touCapValidationError(cap: number): string | null {
  if (isValidTouCap(cap)) return null;
  return `Power cap must be 0 (normal target) or an integer between ${MIN_TOU_CAP_WATTS} and ${MAX_TOU_CAP_WATTS} W.`;
}

function clampUtcOffsetMinutes(minutes: number): number {
  if (!Number.isFinite(minutes)) return 0;
  return Math.max(-720, Math.min(840, Math.trunc(minutes)));
}

function formatUtcOffset(minutes: number): string {
  const clamped = clampUtcOffsetMinutes(minutes);
  const sign = clamped >= 0 ? '+' : '-';
  const abs = Math.abs(clamped);
  const hh = Math.floor(abs / 60).toString().padStart(2, '0');
  const mm = (abs % 60).toString().padStart(2, '0');
  return `UTC${sign}${hh}:${mm}`;
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const HOURS = Array.from({ length: 24 }, (_, i) => i);
const TIER_COLORS: Record<RateTier, string> = {
  'off-peak': 'var(--feat-green)',
  'mid-peak': 'var(--feat-yellow)',
  'on-peak': 'var(--feat-red)',
};
const TIER_BG: Record<RateTier, string> = {
  'off-peak': 'var(--feat-green-dim)',
  'mid-peak': 'var(--feat-yellow-dim)',
  'on-peak': 'var(--feat-red-dim)',
};

interface EditableTier {
  tier: RateTier;
  rate: number;
  cap: number;
}

const DEFAULT_TIERS: EditableTier[] = [
  { tier: 'off-peak', rate: 0.06, cap: 0 },
  { tier: 'mid-peak', rate: 0.10, cap: 800 },
  { tier: 'on-peak', rate: 0.18, cap: 400 },
];

function buildDefaultSchedule(): TouScheduleBlock[] {
  const blocks: TouScheduleBlock[] = [];
  for (let day = 0; day < 7; day++) {
    for (let hour = 0; hour < 24; hour++) {
      // Weekends all off-peak, weekdays: off-peak 19-7, mid-peak 7-11 & 17-19, on-peak 11-17
      let tier: RateTier = 'off-peak';
      if (day >= 1 && day <= 5) {
        if (hour >= 11 && hour < 17) tier = 'on-peak';
        else if ((hour >= 7 && hour < 11) || (hour >= 17 && hour < 19)) tier = 'mid-peak';
      }
      blocks.push({ day, hour, tier });
    }
  }
  return blocks;
}

function readSchedule(saved: TouPowerSchedule) {
  const tiers = new Map<RateTier, EditableTier>();
  const grid: TouScheduleBlock[] = [];
  for (let day = 0; day < DAYS.length; day++) {
    for (const hour of HOURS) {
      const slot = saved.slots.find(({ day: startDay, start_hour: start, end_hour: end }) => {
        if (end < start && hour < end) return startDay == null || startDay === (day + 6) % 7;
        if (startDay != null && startDay !== day) return false;
        return start === 0 && end === 0 || hour >= start && (end < start || hour < end);
      });
      const fallback = DEFAULT_TIERS[0];
      const tier = DEFAULT_TIERS.find(item => item.tier === slot?.label) ?? fallback;
      const entry = {
        ...tier,
        cap: slot?.target_watts ?? 0,
        rate: slot?.rate_per_kwh ?? tier.rate,
      };
      const prior = tiers.get(entry.tier);
      if (prior && (prior.cap !== entry.cap || prior.rate !== entry.rate)) return null;
      tiers.set(entry.tier, entry);
      grid.push({ day, hour, tier: entry.tier });
    }
  }
  return { grid, tiers: DEFAULT_TIERS.map(tier => tiers.get(tier.tier) ?? tier) };
}

export function TouScheduler() {
  const { t } = useTranslation();
  const addAlert = useMinerStore(s => s.addAlert);

  const [enabled, setEnabled] = useState(false);
  const [schedule, setSchedule] = useState<TouScheduleBlock[]>(buildDefaultSchedule);
  const [tiers, setTiers] = useState<EditableTier[]>(DEFAULT_TIERS);
  const [activeBrush, setActiveBrush] = useState<RateTier>('off-peak');
  const [painting, setPainting] = useState(false);
  const [loadState, setLoadState] = useState<'loading' | 'ready' | 'unavailable' | 'unsupported'>('loading');
  const [saving, setSaving] = useState(false);
  const [timezoneMinutes, setTimezoneMinutes] = useState(() =>
    clampUtcOffsetMinutes(-new Date().getTimezoneOffset())
  );
  const [rampDuration, setRampDuration] = useState(60);
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    api.getTouSchedule().then(saved => {
      if (!mounted) return;
      if (!saved || !Array.isArray(saved.slots)) {
        setLoadState('unsupported');
        return;
      }
      // Preserve the saved fixed UTC offset even when slots are empty so browser-local
      // DST/timezone never silently overwrites the miner's configured UTC schedule offset.
      if (saved.timezone_offset_minutes != null) {
        setTimezoneMinutes(clampUtcOffsetMinutes(saved.timezone_offset_minutes));
      } else if (saved.timezone_offset_hours != null) {
        setTimezoneMinutes(clampUtcOffsetMinutes(saved.timezone_offset_hours * 60));
      }
      if (typeof saved.ramp_duration_s === 'number' && Number.isFinite(saved.ramp_duration_s)) {
        setRampDuration(saved.ramp_duration_s);
      }
      if (saved.slots.length > 0) {
        const loaded = readSchedule(saved);
        if (!loaded) {
          setLoadState('unsupported');
          return;
        }
        setSchedule(loaded.grid);
        setTiers(loaded.tiers);
      }
      setEnabled(saved.enabled);
      setLoadState('ready');
    }).catch(() => {
      if (mounted) setLoadState('unavailable');
    });
    return () => { mounted = false; };
  }, []);

  const getTier = useCallback((day: number, hour: number): RateTier => {
    const block = schedule.find(b => b.day === day && b.hour === hour);
    return block?.tier ?? 'off-peak';
  }, [schedule]);

  const paintCell = useCallback((day: number, hour: number) => {
    setSchedule(prev => prev.map(b =>
      b.day === day && b.hour === hour ? { ...b, tier: activeBrush } : b
    ));
  }, [activeBrush]);

  const handleMouseDown = (day: number, hour: number) => {
    setPainting(true);
    paintCell(day, hour);
  };

  const handleMouseEnter = (day: number, hour: number) => {
    if (painting) paintCell(day, hour);
  };

  const handleMouseUp = () => setPainting(false);

  const updateTierRate = (tier: RateTier, rate: number) => {
    setTiers(prev => prev.map(t => t.tier === tier ? { ...t, rate } : t));
  };

  const updateTierCap = (tier: RateTier, rawValue: string) => {
    const cap = rawValue.trim() === '' ? Number.NaN : Number(rawValue);
    setTiers(prev => {
      const next = prev.map(t => t.tier === tier ? { ...t, cap } : t);
      const firstInvalid = next.find(item => !isValidTouCap(item.cap));
      setValidationError(firstInvalid ? touCapValidationError(firstInvalid.cap) : null);
      return next;
    });
  };

  const hasInvalidTierCap = tiers.some(item => !isValidTouCap(item.cap));

  // Estimate daily cost: count hours per tier, multiply by rate * watts
  const liveWatts = useMinerStore(s => getLiveWallWatts(s.stats?.power));
  const wattsIsLive = liveWatts > 0;
  const watts = wattsIsLive ? liveWatts : PLANNING_LOAD_WATTS;
  const estimateDailyCost = (): number => {
    // Average over 7 days
    let totalCost = 0;
    for (const tierConfig of tiers) {
      const hoursPerWeek = schedule.filter(b => b.tier === tierConfig.tier).length;
      const avgHoursPerDay = hoursPerWeek / 7;
      const planningWatts = tierConfig.cap > 0 ? Math.min(watts, tierConfig.cap) : watts;
      totalCost += avgHoursPerDay * (planningWatts / 1000) * tierConfig.rate;
    }
    return totalCost;
  };

  const handleSave = async () => {
    if (loadState !== 'ready' || saving) return;
    const invalidTier = tiers.find(item => !isValidTouCap(item.cap));
    if (invalidTier) {
      setValidationError(touCapValidationError(invalidTier.cap));
      return;
    }
    setValidationError(null);
    const slots: TouPowerSlot[] = [];
    for (let day = 0; day < DAYS.length; day++) {
      let start = 0;
      for (let end = 1; end <= HOURS.length; end++) {
        const tier = getTier(day, start);
        if (end !== HOURS.length && getTier(day, end) === tier) continue;
        const config = tiers.find(item => item.tier === tier);
        if (!config) continue;
        slots.push({
          day, label: tier, start_hour: start, end_hour: end,
          target_watts: config.cap, rate_per_kwh: config.rate,
        });
        start = end;
      }
    }
    setSaving(true);
    try {
      const data = await api.saveTouSchedule({
        enabled,
        slots,
        timezone_offset_minutes: clampUtcOffsetMinutes(timezoneMinutes),
        ramp_duration_s: rampDuration,
      });
      if (data.status !== 'ok' || data.persisted !== true) {
        addAlert('warning', data.message || 'Failed to save TOU schedule.');
      } else {
        addAlert('info', data.message || 'TOU schedule saved.');
      }
    } catch (error) {
      addAlert('warning', error instanceof Error ? error.message : 'Failed to save TOU schedule.');
    } finally {
      setSaving(false);
    }
  };

  const tierLabel = (tier: RateTier): string => {
    if (tier === 'off-peak') return t('tou.offPeak');
    if (tier === 'mid-peak') return t('tou.midPeak');
    return t('tou.onPeak');
  };

  const touEnabledLabelId = 'tou-enabled-label';

  return (
    <div className="feat-page">
      <div className="feat-header">
        <h2 className="feat-title">
          {t('tou.title')}
          <InfoDot
            placement="bottom"
            label="What time-of-use scheduling does"
            content={
              <>
                Paint a weekly grid of when your electricity is cheap (off-peak),
                medium (mid-peak), or expensive (on-peak). DCENT_OS then mines
                at your usual target or at a lower watt cap. Drag to
                paint blocks with the selected rate tier.
              </>
            }
          />
        </h2>
        <p className="feat-subtitle">{t('tou.subtitle')}</p>
      </div>

      {/* Enable toggle */}
      <div className="feat-card">
        <label className="feat-toggle-row">
          <span className="feat-toggle-label" id={touEnabledLabelId}>{t('common.enabled')}</span>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-labelledby={touEnabledLabelId}
            className={`feat-toggle ${enabled ? 'active' : ''}`}
            onClick={() => setEnabled(!enabled)}
          >
            <span className="feat-toggle-knob" />
          </button>
        </label>
      </div>

      {/* Tier Configuration */}
      <div className="feat-card">
        <h3 className="feat-card-title">Rate Tiers</h3>
        <div className="feat-tier-grid">
          {tiers.map(tierConfig => (
            <div key={tierConfig.tier} className="feat-tier-row">
              <div
                className="feat-tier-badge"
                style={{ background: TIER_BG[tierConfig.tier], color: TIER_COLORS[tierConfig.tier] }}
              >
                {tierConfig.tier === 'off-peak' ? t('tou.offPeak')
                  : tierConfig.tier === 'mid-peak' ? t('tou.midPeak')
                  : t('tou.onPeak')}
              </div>
              <div className="feat-tier-inputs">
                <div className="feat-input-group">
                  <label className="feat-label-sm">{t('tou.rate')}</label>
                  <input
                    type="number"
                    step="0.01"
                    min="0"
                    value={tierConfig.rate}
                    onChange={e => updateTierRate(tierConfig.tier, Number(e.target.value))}
                    className="feat-input feat-input-sm"
                    aria-label={`${tierConfig.tier} electricity rate`}
                  />
                </div>
                <div className="feat-input-group">
                  <label className="feat-label-sm">Power cap (W)</label>
                  <input
                    type="number"
                    min={0}
                    max={MAX_TOU_CAP_WATTS}
                    step={1}
                    value={Number.isNaN(tierConfig.cap) ? '' : tierConfig.cap}
                    onChange={e => updateTierCap(tierConfig.tier, e.target.value)}
                    className="feat-input feat-input-sm"
                    aria-label={`${tierConfig.tier} power cap`}
                    aria-invalid={!isValidTouCap(tierConfig.cap)}
                  />
                  {!isValidTouCap(tierConfig.cap) && (
                    <span role="alert" className="feat-field-error">
                      {touCapValidationError(tierConfig.cap)}
                    </span>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Brush selector */}
      <div className="feat-card">
        <h3 className="feat-card-title">{t('tou.weeklySchedule')}</h3>
        <p className="feat-hint">{t('tou.clickDrag')}</p>

        <div className="feat-brush-row">
          {(['off-peak', 'mid-peak', 'on-peak'] as RateTier[]).map(tier => (
              <button
                type="button"
                key={tier}
                className={`feat-brush-btn ${activeBrush === tier ? 'active' : ''}`}
                aria-pressed={activeBrush === tier}
                aria-label={`Brush: ${tierLabel(tier)}`}
                style={{
                borderColor: activeBrush === tier ? TIER_COLORS[tier] : 'var(--border)',
                background: activeBrush === tier ? TIER_BG[tier] : 'var(--card-bg)',
                color: activeBrush === tier ? TIER_COLORS[tier] : 'var(--text-secondary)',
              }}
              onClick={() => setActiveBrush(tier)}
            >
              <span className="feat-brush-dot" style={{ background: TIER_COLORS[tier] }} />
              {tier === 'off-peak' ? t('tou.offPeak')
                : tier === 'mid-peak' ? t('tou.midPeak')
                : t('tou.onPeak')}
            </button>
          ))}
        </div>

        {/* Schedule grid */}
        <div
          className="feat-schedule-grid"
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
        >
          {/* Hour headers */}
          <div className="feat-grid-header">
            <div className="feat-grid-label" />
            {HOURS.map(h => (
              <div key={h} className="feat-grid-hour">
                {h.toString().padStart(2, '0')}
              </div>
            ))}
          </div>

          {/* Day rows */}
          {DAYS.map((dayName, dayIdx) => (
            <div key={dayIdx} className="feat-grid-row">
              <div className="feat-grid-label">{dayName}</div>
              {HOURS.map(hour => {
                const tier = getTier(dayIdx, hour);
                return (
                    <div
                      key={hour}
                      className="feat-grid-cell"
                      role="button"
                      tabIndex={0}
                      aria-label={`${dayName} ${hour.toString().padStart(2, '0')}:00. Current tier ${tierLabel(tier)}. Apply ${tierLabel(activeBrush)}.`}
                      aria-pressed={tier === activeBrush}
                      style={{ background: TIER_COLORS[tier] }}
                      onMouseDown={() => handleMouseDown(dayIdx, hour)}
                      onMouseEnter={() => handleMouseEnter(dayIdx, hour)}
                      onKeyDown={e => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          paintCell(dayIdx, hour);
                        }
                      }}
                      onFocus={() => {
                        if (painting) {
                          paintCell(dayIdx, hour);
                        }
                      }}
                    />
                );
              })}
            </div>
          ))}
        </div>

        <p className="feat-hint" style={{ marginTop: 10 }}>
          Use 0 for your normal power target or 200–1,800 W for a cap.
          The schedule uses a fixed UTC offset of {formatUtcOffset(timezoneMinutes)} ({timezoneMinutes} minutes).
          Saving applies after restart when power-target tuning is active.
        </p>
        {validationError && <p role="alert">{validationError}</p>}
        {loadState === 'loading' && <p role="status">Loading the saved schedule…</p>}
        {loadState === 'unavailable' && <p role="alert">Could not read the saved TOU schedule.</p>}
        {loadState === 'unsupported' && (
          <p role="alert">The saved schedule uses rates or caps this editor cannot represent.</p>
        )}
      </div>

      {/* Cost Preview */}
      <div className="feat-card feat-cost-preview">
        <div className="feat-cost-row">
          <span className="feat-cost-label">
            {wattsIsLive ? t('tou.estimatedDailyCost') : 'Planning Daily Cost'}
          </span>
          <span className="feat-cost-value">${estimateDailyCost().toFixed(2)}</span>
        </div>
        <div className="feat-cost-row">
          <span className="feat-cost-label">
            {wattsIsLive ? 'Monthly Estimate' : 'Planning Monthly Cost'}
          </span>
          <span className="feat-cost-value">${(estimateDailyCost() * 30).toFixed(2)}</span>
        </div>
        {!wattsIsLive && (
          <p className="feat-hint">
            Planning cost uses a 1,100 W load assumption because live wall-power telemetry
            is unavailable. It is not a measured current draw.
          </p>
        )}
        <div className="feat-cost-detail">
          {tiers.map(tierConfig => {
            const hoursPerWeek = schedule.filter(b => b.tier === tierConfig.tier).length;
            return (
              <div key={tierConfig.tier} className="feat-cost-tier">
                <span
                  className="feat-cost-dot"
                  style={{ background: TIER_COLORS[tierConfig.tier] }}
                />
                <span>{hoursPerWeek}h/wk @ ${tierConfig.rate}/kWh</span>
                <span className="feat-cost-behavior">{tierConfig.cap > 0 ? `${tierConfig.cap} W cap` : 'Normal target'}</span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Save */}
      <div className="feat-actions">
        <button
          type="button"
          className="feat-btn feat-btn-primary"
          onClick={handleSave}
          disabled={loadState !== 'ready' || saving || hasInvalidTierCap}
        >
          {t('common.save')}
        </button>
      </div>
    </div>
  );
}
