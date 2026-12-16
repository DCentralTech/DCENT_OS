// Immersion & Hydro Cooling Control — wired to real dcentrald cooling endpoints
// (GET /api/thermal/cooling_modes + GET/POST /api/config thermal posture).

import React, { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { CoolantType, ImmersionConfig } from '../../api/feature-types';
import { useTranslation } from '../../i18n/i18n';
import { useMinerStore } from '../../store/miner';
import { InfoDot } from '../common/Tooltip';

type CoolingTopology = 'air' | 'immersion' | 'hydro';

interface CoolingModeEntry {
  mode: string;
  value: number;
  fans_disabled: boolean;
  requires_pid_loop: boolean;
}

const COOLANT_OPTIONS: { value: CoolantType; label: string; maxTemp: number; description: string }[] = [
  { value: 'mineral-oil', label: 'Mineral Oil', maxTemp: 85, description: 'Common single-phase bath. Reliable dielectric transfer.' },
  { value: 'dielectric-fluid', label: 'Dielectric Fluid', maxTemp: 90, description: '3M Novec / Fluorinert low-viscosity immersion.' },
  { value: 'engineered-fluid', label: 'Engineered Fluid', maxTemp: 95, description: 'BitCool / ThermaSafe high-flashpoint bath.' },
  { value: 'custom', label: 'Hydro / Glycol Loop', maxTemp: 75, description: 'Closed-loop waterblock + radiator coolant circuit.' },
];

const IMMERSION_STORAGE_KEY = 'dcentos-immersion-config';

const DEFAULT_IMMERSION_CONFIG: ImmersionConfig = {
  enabled: false,
  coolantType: 'mineral-oil',
  maxChipTempC: 85,
  inletTempC: null,
  outletTempC: null,
  flowRateLpm: null,
};

function loadSavedLoopPrefs(): ImmersionConfig {
  try {
    const raw = localStorage.getItem(IMMERSION_STORAGE_KEY);
    if (raw) return { ...DEFAULT_IMMERSION_CONFIG, ...(JSON.parse(raw) as Partial<ImmersionConfig>) };
  } catch { /* ignore */ }
  return { ...DEFAULT_IMMERSION_CONFIG };
}

export function ImmersionMode() {
  const { t } = useTranslation();
  const addAlert = useMinerStore(s => s.addAlert);
  const chains = useMinerStore(s => s.status?.chains ?? []);

  const [config, setConfig] = useState<ImmersionConfig>(loadSavedLoopPrefs);
  const [topology, setTopology] = useState<CoolingTopology>(config.enabled ? 'immersion' : 'air');
  const [daemonModes, setDaemonModes] = useState<CoolingModeEntry[]>([]);
  const [taxonomyReadOnly, setTaxonomyReadOnly] = useState<boolean>(true);
  const [daemonTargetTemp, setDaemonTargetTemp] = useState<number | null>(null);
  const [daemonMaxPwm, setDaemonMaxPwm] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api.getCoolingModes()
      .then(res => {
        if (cancelled) return;
        setDaemonModes(res?.cooling_modes ?? []);
        setTaxonomyReadOnly(Boolean(res?.read_only));
      })
      .catch(() => { /* keep defaults */ });
    api.getConfig()
      .then(cfg => {
        if (cancelled || !cfg?.thermal) return;
        if (typeof cfg.thermal.target_temp_c === 'number') {
          setDaemonTargetTemp(cfg.thermal.target_temp_c);
        }
        if (typeof cfg.thermal.fan_max_pwm === 'number') {
          setDaemonMaxPwm(cfg.thermal.fan_max_pwm);
        }
      })
      .catch(() => { /* ignore */ });
    return () => { cancelled = true; };
  }, []);

  const selectedCoolant = COOLANT_OPTIONS.find(c => c.value === config.coolantType);
  const activeDaemonMode = daemonModes.find(m => m.mode.toLowerCase() === topology) ?? null;

  const update = (partial: Partial<ImmersionConfig>) => {
    setConfig(prev => {
      const next = { ...prev, ...partial };
      if (partial.coolantType) {
        const coolant = COOLANT_OPTIONS.find(c => c.value === partial.coolantType);
        if (coolant) next.maxChipTempC = coolant.maxTemp;
      }
      return next;
    });
  };

  const selectTopology = (next: CoolingTopology) => {
    setTopology(next);
    update({
      enabled: next !== 'air',
      coolantType: next === 'hydro' ? 'custom' : config.coolantType === 'custom' ? 'mineral-oil' : config.coolantType,
      maxChipTempC: next === 'hydro' ? 75 : next === 'immersion' ? 85 : 70,
    });
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      localStorage.setItem(IMMERSION_STORAGE_KEY, JSON.stringify(config));
    } catch { /* ignore storage quota */ }

    const targetTempC = Math.max(45, Math.min(85, config.maxChipTempC - 12));
    const hotTempC = Math.max(targetTempC + 5, Math.min(95, config.maxChipTempC));
    const fanMaxPwm = topology === 'immersion' ? 0 : topology === 'hydro' ? 50 : (daemonMaxPwm ?? 30);

    try {
      await api.updateConfig({
        thermal: {
          target_temp_c: targetTempC,
          hot_temp_c: hotTempC,
          fan_max_pwm: fanMaxPwm,
        },
      });
      setDaemonTargetTemp(targetTempC);
      setDaemonMaxPwm(fanMaxPwm);
      addAlert(
        'info',
        `Saved ${topology.toUpperCase()} thermal limits to dcentrald (target ${targetTempC}°C, hot ${hotTempC}°C, fan cap ${fanMaxPwm}%).`,
      );
    } catch {
      addAlert(
        'warning',
        'Loop preferences saved locally; daemon thermal write was rejected or requires operator authentication.',
      );
    } finally {
      setSaving(false);
    }
  };

  const deltaT = (config.inletTempC !== null && config.outletTempC !== null)
    ? config.outletTempC - config.inletTempC
    : null;

  const chipTemps = chains.filter(c => c.temp_c > 0).map(c => c.temp_c);
  const maxChipTemp = chipTemps.length > 0 ? Math.max(...chipTemps) : 0;
  const avgChipTemp = chipTemps.length > 0
    ? chipTemps.reduce((s, val) => s + val, 0) / chipTemps.length
    : 0;

  return (
    <div className="feat-page" data-testid="immersion-hydro-panel">
      <div className="feat-header">
        <h2 className="feat-title feat-title-blue">
          {t('immersion.title')} &amp; Hydro Cooling
          <InfoDot
            placement="bottom"
            label="Backend cooling taxonomy"
            content={
              <>
                Reads live cooling-mode predicates from <code>/api/thermal/cooling_modes</code> and
                persists thermal target and fan-cap limits to <code>/api/config</code>.
              </>
            }
          />
        </h2>
        <p className="feat-subtitle">
          {t('immersion.subtitle')} · Daemon thermal target: {daemonTargetTemp != null ? `${daemonTargetTemp}°C` : '—'}
          {daemonMaxPwm != null ? ` · Fan cap: ${daemonMaxPwm}%` : ''}
        </p>
      </div>

      {/* Cooling Topology Selector backed by /api/thermal/cooling_modes */}
      <div className="cooling-mode-grid">
        {([
          { id: 'air' as const, title: 'AIR (HOME / STOCK)', detail: 'PWM PID fan control · cut-hash-before-noise enforced.' },
          { id: 'immersion' as const, title: 'IMMERSION BATH', detail: 'Dielectric fluid bath · fan-tach suppression · raised thermal band.' },
          { id: 'hydro' as const, title: 'HYDRO LOOP', detail: 'Closed waterblock loop · inlet/outlet delta-T & flow monitoring.' },
        ]).map(opt => {
          const entry = daemonModes.find(m => m.mode.toLowerCase() === (opt.id === 'air' ? 'auto' : opt.id));
          return (
            <button
              key={opt.id}
              type="button"
              className={`cooling-mode-card ${topology === opt.id ? 'is-selected' : ''}`}
              aria-pressed={topology === opt.id}
              onClick={() => selectTopology(opt.id)}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                <strong style={{ fontFamily: 'var(--font-mono)', fontSize: '.78rem' }}>{opt.title}</strong>
                <span className="hero-kpi-badge">
                  {entry ? (entry.fans_disabled ? 'FANS OFF' : 'PID FAN') : 'READY'}
                </span>
              </div>
              <span style={{ fontSize: '.72rem', color: 'var(--fg-secondary)' }}>{opt.detail}</span>
            </button>
          );
        })}
      </div>

      {activeDaemonMode && (
        <div className="cp-arch-panel cp-arch-panel--cyan" style={{ padding: '10px 14px', marginBottom: 14, fontSize: '.74rem', fontFamily: 'var(--font-mono)' }}>
          DAEMON TAXONOMY ({activeDaemonMode.mode.toUpperCase()}): fans_disabled={String(activeDaemonMode.fans_disabled)} · requires_pid_loop={String(activeDaemonMode.requires_pid_loop)}
          {taxonomyReadOnly ? ' · taxonomy read-only (thermal targets persist via /api/config)' : ''}
        </div>
      )}

      {topology !== 'air' && (
        <>
          <div className="feat-card">
            <h3 className="feat-card-title">{t('immersion.coolantType')}</h3>
            <div className="feat-coolant-grid">
              {COOLANT_OPTIONS.map(coolant => (
                <button
                  type="button"
                  key={coolant.value}
                  className={`feat-coolant-card ${config.coolantType === coolant.value ? 'active' : ''}`}
                  aria-pressed={config.coolantType === coolant.value}
                  aria-label={`${coolant.label}. ${coolant.description} Max ${coolant.maxTemp}C.`}
                  onClick={() => update({ coolantType: coolant.value })}
                >
                  <div className="feat-coolant-name">{coolant.label}</div>
                  <div className="feat-coolant-desc">{coolant.description}</div>
                  <div className="feat-coolant-temp">Max: {coolant.maxTemp}°C</div>
                </button>
              ))}
            </div>
          </div>

          <div className="feat-card">
            <h3 className="feat-card-title">Thermal &amp; Coolant Loop Limits</h3>
            <div className="feat-form-grid">
              <div className="feat-input-group">
                <label className="feat-label" htmlFor="immersion-max-chip-temp">{t('immersion.maxChipTemp')}</label>
                <div className="feat-safety-display">
                  <input
                    id="immersion-max-chip-temp"
                    type="range"
                    min="60"
                    max="95"
                    value={config.maxChipTempC}
                    onChange={e => update({ maxChipTempC: Number(e.target.value) })}
                    className="feat-range"
                  />
                  <span className="feat-range-value" aria-live="polite">{config.maxChipTempC}°C</span>
                </div>
                {selectedCoolant && (
                  <div className="feat-hint">Recommended ceiling for {selectedCoolant.label}: {selectedCoolant.maxTemp}°C</div>
                )}
              </div>

              <div className="feat-input-group">
                <label className="feat-label" htmlFor="immersion-inlet-temp">{t('immersion.inletTemp')}</label>
                <input
                  id="immersion-inlet-temp"
                  type="number"
                  min="0"
                  max="80"
                  value={config.inletTempC ?? ''}
                  onChange={e => update({ inletTempC: e.target.value ? Number(e.target.value) : null })}
                  placeholder="Optional °C"
                  className="feat-input"
                />
              </div>

              <div className="feat-input-group">
                <label className="feat-label" htmlFor="immersion-outlet-temp">{t('immersion.outletTemp')}</label>
                <input
                  id="immersion-outlet-temp"
                  type="number"
                  min="0"
                  max="100"
                  value={config.outletTempC ?? ''}
                  onChange={e => update({ outletTempC: e.target.value ? Number(e.target.value) : null })}
                  placeholder="Optional °C"
                  className="feat-input"
                />
              </div>

              <div className="feat-input-group">
                <label className="feat-label" htmlFor="immersion-flow-rate">{t('immersion.flowRate')}</label>
                <input
                  id="immersion-flow-rate"
                  type="number"
                  min="0"
                  step="0.1"
                  value={config.flowRateLpm ?? ''}
                  onChange={e => update({ flowRateLpm: e.target.value ? Number(e.target.value) : null })}
                  placeholder="L/min"
                  className="feat-input"
                />
              </div>
            </div>
          </div>

          <div className="feat-card">
            <h3 className="feat-card-title">Live Cooling Telemetry</h3>
            <div className="feat-immersion-metrics">
              <div className="feat-metric-card feat-metric-blue">
                <div className="feat-metric-label">Avg Chip Temp</div>
                <div className="feat-metric-value">{avgChipTemp > 0 ? `${avgChipTemp.toFixed(1)}°C` : 'N/A'}</div>
              </div>
              <div className="feat-metric-card feat-metric-blue">
                <div className="feat-metric-label">Max Chip Temp</div>
                <div className="feat-metric-value" style={{ color: maxChipTemp > config.maxChipTempC ? 'var(--red)' : 'var(--cyan)' }}>
                  {maxChipTemp > 0 ? `${maxChipTemp.toFixed(1)}°C` : 'N/A'}
                </div>
              </div>
              {deltaT !== null && (
                <div className="feat-metric-card feat-metric-blue">
                  <div className="feat-metric-label">{t('immersion.deltaT')}</div>
                  <div className="feat-metric-value">{deltaT.toFixed(1)}°C</div>
                </div>
              )}
              {config.flowRateLpm !== null && (
                <div className="feat-metric-card feat-metric-blue">
                  <div className="feat-metric-label">{t('immersion.flowRate')}</div>
                  <div className="feat-metric-value">{config.flowRateLpm} L/min</div>
                </div>
              )}
            </div>
          </div>
        </>
      )}

      <div className="feat-actions">
        <button type="button" className="feat-btn feat-btn-primary" disabled={saving} onClick={() => { void handleSave(); }}>
          {saving ? 'Applying to dcentrald…' : `${t('common.save')} & Sync Thermal Limits`}
        </button>
      </div>
    </div>
  );
}
