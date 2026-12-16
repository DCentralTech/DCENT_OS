import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/client';
import { autotunerApi, type AutoTunerModeRequest } from '../../api/autotuner';
import { useMinerStore } from '../../store/miner';
import { ActionButton } from '../common/ActionButton';
import { formatFrequency, formatVoltage, voltageToPic } from '../../utils/format';
import { getLiveWallWatts } from '../../utils/power';
import type { MinerTypeResponse } from '../../api/types';

type UniversalProfileId =
  | 'quiet_heater'
  | 'eco'
  | 'balanced'
  | 'overclock'
  | 'immersion'
  | 'hydro'
  | 'custom';

interface ProfileBlade {
  id: Exclude<UniversalProfileId, 'custom'>;
  label: string;
  tag: string;
  description: string;
  freqFrac: number;
  voltFrac: number;
  fanMode: 'quiet' | 'balanced' | 'performance' | 'immersion' | 'hydro';
  targetTempC: number;
  maxFanPwm: number;
}

const UNIVERSAL_BLADES: ProfileBlade[] = [
  {
    id: 'quiet_heater',
    label: 'QUIET / HEATER',
    tag: 'HOME CAP',
    description: 'Cut-hash-before-noise thermal ceiling (PWM <= 30%) tuned for living-space heat.',
    freqFrac: 0.25,
    voltFrac: 0.2,
    fanMode: 'quiet',
    targetTempC: 58,
    maxFanPwm: 30,
  },
  {
    id: 'eco',
    label: 'ECO',
    tag: 'LOW J/TH',
    description: 'Targets minimum joules per terahash inside the detected silicon PVT envelope.',
    freqFrac: 0.45,
    voltFrac: 0.35,
    fanMode: 'quiet',
    targetTempC: 60,
    maxFanPwm: 45,
  },
  {
    id: 'balanced',
    label: 'BALANCED',
    tag: 'STOCK CLASS',
    description: 'Nominal steady-state frequency and rail voltage with balanced acoustic headroom.',
    freqFrac: 0.65,
    voltFrac: 0.55,
    fanMode: 'balanced',
    targetTempC: 62,
    maxFanPwm: 65,
  },
  {
    id: 'overclock',
    label: 'OVERCLOCK',
    tag: 'CIRCUIT CAP',
    description: 'Upper PVT-clamped hashrate envelope. Requires adequate PSU and high airflow.',
    freqFrac: 0.92,
    voltFrac: 0.85,
    fanMode: 'performance',
    targetTempC: 66,
    maxFanPwm: 95,
  },
  {
    id: 'immersion',
    label: 'IMMERSION',
    tag: 'DIELECTRIC',
    description: 'Single-phase dielectric bath posture: fan-tach fault bypass and elevated liquid ceiling.',
    freqFrac: 0.82,
    voltFrac: 0.72,
    fanMode: 'immersion',
    targetTempC: 72,
    maxFanPwm: 0,
  },
  {
    id: 'hydro',
    label: 'HYDRO',
    tag: 'LIQUID LOOP',
    description: 'Closed-loop waterplate cooling with inlet/outlet delta-T guard and radiator fan target.',
    freqFrac: 0.88,
    voltFrac: 0.78,
    fanMode: 'hydro',
    targetTempC: 68,
    maxFanPwm: 50,
  },
];

function BladeIcon({ id }: { id: ProfileBlade['id'] }) {
  const props = { width: 18, height: 18, viewBox: '0 0 20 20', fill: 'none', stroke: 'currentColor', strokeWidth: 1.6, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true as const };
  switch (id) {
    case 'quiet_heater':
      return <svg {...props}><path d="M10 3c2 2.4 3 4.3 3 6.5a3 3 0 11-6 0c0-2.2 1-4.1 3-6.5z" /><path d="M4 16h12" /></svg>;
    case 'eco':
      return <svg {...props}><path d="M4 15c0-6 5-10 12-11-1 7-5 11-11 11H4z" /><path d="M4 15l6-6" /></svg>;
    case 'balanced':
      return <svg {...props}><path d="M10 3v14M4 7h12M6 7l-2 5h4l-2-5zM14 7l-2 5h4l-2-5z" /></svg>;
    case 'overclock':
      return <svg {...props}><path d="M11 2L4 11h5l-1 7 8-10h-5l0-6z" /></svg>;
    case 'immersion':
      return <svg {...props}><rect x="3" y="4" width="14" height="12" rx="1.5" /><path d="M3 9c2.5-1.5 4.5 1.5 7 0s4.5 1.5 7 0" /></svg>;
    case 'hydro':
      return <svg {...props}><path d="M10 2.5C7 6.5 5 9 5 12a5 5 0 0010 0c0-3-2-5.5-5-9.5z" /><path d="M8 12.5a2 2 0 002 2" /></svg>;
  }
}

function clampToStep(val: number, min: number, max: number, step: number): number {
  const clamped = Math.max(min, Math.min(max, val));
  return Math.round(clamped / step) * step;
}

export function TuningProfiles() {
  const status = useMinerStore(s => s.status);
  const addAlert = useMinerStore(s => s.addAlert);
  const chains = status?.chains ?? [];

  const [activeProfile, setActiveProfile] = useState<UniversalProfileId>('balanced');
  const [pendingProfile, setPendingProfile] = useState<ProfileBlade['id'] | null>(null);
  const [applying, setApplying] = useState(false);
  const [customChains, setCustomChains] = useState<{ id: number; freq: number; voltage: number }[]>([]);
  const [miner, setMiner] = useState<MinerTypeResponse | null>(null);
  const [supportedCoolingModes, setSupportedCoolingModes] = useState<string[]>([]);
  const [envelopeError, setEnvelopeError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api.getMinerType()
      .then(r => { if (!cancelled) setMiner(r); })
      .catch(() => { if (!cancelled) setMiner(null); });
    api.getCoolingModes()
      .then(r => {
        if (!cancelled && Array.isArray(r?.cooling_modes)) {
          setSupportedCoolingModes(r.cooling_modes.map(m => String(m.mode).toLowerCase()));
        }
      })
      .catch(() => { /* optional taxonomy */ });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (chains.length > 0 && customChains.length === 0) {
      setCustomChains(chains.map(c => ({
        id: c.id,
        freq: c.frequency_mhz,
        voltage: c.voltage_mv,
      })));
    }
  }, [chains, customChains.length]);

  const detectedAsic = miner?.asic ?? null;
  const isS9PresetSku = detectedAsic == null || /1387/.test(detectedAsic);
  const voltageFixed = !!miner?.voltage_fixed;
  const mixLevelsSupported = !!miner?.mix_levels_supported;
  const pvtFreqMin = miner?.pvt_freq_min_mhz ?? 0;
  const pvtFreqMax = miner?.pvt_freq_max_mhz ?? 0;
  const pvtVoltMin = miner?.pvt_voltage_min_mv ?? 0;
  const pvtVoltMax = miner?.pvt_voltage_max_mv ?? 0;
  const haveEnvelope = pvtFreqMin > 0 && pvtFreqMax > 0;

  const effFreqMin = haveEnvelope ? pvtFreqMin : 400;
  const effFreqMax = haveEnvelope ? pvtFreqMax : 650;
  const effVoltMin = haveEnvelope && pvtVoltMin > 0 ? pvtVoltMin : 7500;
  const effVoltMax = haveEnvelope && pvtVoltMax > 0 ? pvtVoltMax : 9100;

  const computedBlades = useMemo(() => UNIVERSAL_BLADES.map(b => {
    const freq = clampToStep(effFreqMin + (effFreqMax - effFreqMin) * b.freqFrac, effFreqMin, effFreqMax, 5);
    const voltage = voltageFixed
      ? effVoltMin
      : clampToStep(effVoltMin + (effVoltMax - effVoltMin) * b.voltFrac, effVoltMin, effVoltMax, 50);
    return { ...b, freq, voltage };
  }), [effFreqMin, effFreqMax, effVoltMin, effVoltMax, voltageFixed]);

  const confirmProfile = async () => {
    if (!pendingProfile) return;
    const blade = computedBlades.find(b => b.id === pendingProfile);
    if (!blade) return;
    setApplying(true);
    setPendingProfile(null);
    setActiveProfile(blade.id);

    const actions: string[] = [];
    const warnings: string[] = [];

    // 1. Save to daemon profile library
    try {
      await api.saveProfile({
        name: blade.id,
        frequency_mhz: blade.freq,
        voltage_mv: blade.voltage,
        fan_mode: blade.fanMode,
      });
      actions.push('profile saved');
    } catch {
      warnings.push('profile library save failed');
    }

    // 2. Dispatch live autotuner intent via PUT /api/autotuner/active
    const tunerReq: AutoTunerModeRequest = blade.id === 'quiet_heater'
      ? { mode: 'heater', btu_h: Math.round((status?.power?.btu_h ?? 2500)) }
      : blade.id === 'eco'
        ? { mode: 'efficiency' }
        : blade.id === 'overclock'
          ? { mode: 'performance' }
          : { mode: 'manual', freq_mhz: blade.freq, voltage_mv: blade.voltage };
    try {
      await autotunerApi.setMode(tunerReq);
      actions.push(`tuner=${tunerReq.mode}`);
    } catch {
      warnings.push('tuner mode stayed unchanged (check autotuner state)');
    }

    // 3. Persist thermal/cooling target when Immersion/Hydro/Quiet selected
    if (blade.id === 'immersion' || blade.id === 'hydro' || blade.id === 'quiet_heater') {
      try {
        await api.updateConfig({
          thermal: {
            target_temp_c: blade.targetTempC,
            fan_max_pwm: blade.maxFanPwm,
          },
        });
        actions.push(`thermal target=${blade.targetTempC}C`);
      } catch {
        warnings.push('thermal config write requires daemon auth/restart');
      }
    }

    setApplying(false);
    if (warnings.length === 0) {
      addAlert('info', `${blade.label} applied (${blade.freq} MHz · ${(blade.voltage / 1000).toFixed(2)} V): ${actions.join(', ')}.`);
    } else {
      addAlert('warning', `${blade.label} partial apply (${actions.join(', ') || 'none'}): ${warnings.join('; ')}.`);
    }
  };

  const updateCustomChain = (index: number, field: 'freq' | 'voltage', value: number) => {
    if (field === 'freq' && haveEnvelope && (value < pvtFreqMin || value > pvtFreqMax)) {
      setEnvelopeError(`Your SKU only supports ${pvtFreqMin}–${pvtFreqMax} MHz`);
      return;
    }
    if (field === 'voltage' && voltageFixed) {
      setEnvelopeError('This SKU has a fixed-voltage VRM. Voltage cannot be adjusted.');
      return;
    }
    if (field === 'voltage' && haveEnvelope && pvtVoltMin > 0 && pvtVoltMax > 0 && (value < pvtVoltMin || value > pvtVoltMax)) {
      setEnvelopeError(`Your SKU only supports ${pvtVoltMin}–${pvtVoltMax} mV`);
      return;
    }
    setEnvelopeError(null);
    setCustomChains(prev => prev.map((c, i) => i === index ? { ...c, [field]: value } : c));
  };

  const applyCustom = async () => {
    const failures: string[] = [];
    let freqWrites = 0;
    let voltWrites = 0;
    let voltageUnsupportedSku = false;

    for (let i = 0; i < customChains.length; i++) {
      const entry = customChains[i];
      const live = chains[i];
      try {
        await api.setChipFrequency({ chain: entry.id, chip: -1, freq_mhz: entry.freq, confirm: true });
        freqWrites++;
      } catch {
        failures.push(`chain ${entry.id} frequency`);
      }

      const voltageChanged = live ? entry.voltage !== live.voltage_mv : false;
      if (voltageChanged && !voltageFixed) {
        const picValue = isS9PresetSku ? voltageToPic(entry.voltage / 1000) : null;
        if (picValue == null) {
          voltageUnsupportedSku = true;
        } else {
          try {
            await api.setChipVoltage({ chain: entry.id, pic_value: picValue, confirm: true });
            voltWrites++;
          } catch {
            failures.push(`chain ${entry.id} voltage`);
          }
        }
      }
    }

    if (failures.length > 0) {
      addAlert('warning', `Custom tuning partially failed: ${failures.join(', ')}.`);
    } else if (freqWrites + voltWrites === 0) {
      addAlert('info', 'No pending changes to apply.');
    } else {
      const parts = [`${freqWrites} frequency`];
      if (voltWrites > 0) parts.push(`${voltWrites} voltage`);
      addAlert('info', `Custom tuning applied (${parts.join(' + ')} write${freqWrites + voltWrites === 1 ? '' : 's'}).`);
    }
    if (voltageUnsupportedSku) {
      addAlert('warning', 'Per-chain PIC voltage writes apply to S9/BM1387 rails only; frequency changes were applied.');
    }
  };

  const hasPendingCustomChanges = customChains.some((c, i) => {
    const live = chains[i];
    if (!live) return false;
    return c.freq !== live.frequency_mhz || c.voltage !== live.voltage_mv;
  });

  const revertCustom = () => {
    setCustomChains(chains.map(c => ({ id: c.id, freq: c.frequency_mhz, voltage: c.voltage_mv })));
    setEnvelopeError(null);
  };

  const activeBlade = computedBlades.find(b => b.id === activeProfile);
  const skuLabel = miner?.model ?? miner?.hashboard ?? detectedAsic ?? 'Auto-detected SKU';
  const skuEnvelopeText = haveEnvelope
    ? `${pvtFreqMin}–${pvtFreqMax} MHz${pvtVoltMin > 0 && pvtVoltMax > 0 ? ` · ${pvtVoltMin}–${pvtVoltMax} mV` : ''}`
    : `${effFreqMin}–${effFreqMax} MHz (default bounds)`;

  const liveWatts = getLiveWallWatts(status?.power);
  const liveThs = (status?.hashrate_ghs ?? 0) / 1000;
  const liveJth = liveWatts > 0 && liveThs > 0 ? (liveWatts / liveThs).toFixed(1) : '—';

  return (
    <div className="page-content">
      <div className="page-hero-strip">
        <div className="page-hero-summary">
          <div className="page-hero-eyebrow">UNIVERSAL PVT TUNING</div>
          <div className="page-hero-title">Profile Blade Bar</div>
          <div className="page-hero-stat">{activeBlade?.label ?? 'CUSTOM PER-CHAIN'}</div>
          <div className="page-hero-substat">
            {activeBlade?.description ?? 'Direct per-chain frequency and rail-voltage sliders clamped to your detected silicon envelope.'}
          </div>
        </div>
        <div className="hero-kpi-strip">
          <div className="hero-kpi">
            <div className="kpi-label">SKU Envelope</div>
            <div className="kpi-value"><span className="kpi-num-anim" style={{ fontSize: '0.95rem' }}>{skuLabel}</span></div>
            <div className="kpi-sub">{skuEnvelopeText}</div>
          </div>
          <div className="hero-kpi">
            <div className="kpi-label">Live Wall Power</div>
            <div className="kpi-value"><span className="kpi-num-anim">{liveWatts > 0 ? `${Math.round(liveWatts)} W` : '—'}</span></div>
          </div>
          <div className="hero-kpi">
            <div className="kpi-label">Live Efficiency</div>
            <div className="kpi-value"><span className="kpi-num-anim">{liveJth}</span>{liveJth !== '—' && <span className="unit">J/TH</span>}</div>
          </div>
          <div className="hero-kpi">
            <div className="kpi-label">Cooling Taxonomy</div>
            <div className="kpi-value"><span className="kpi-num-anim" style={{ fontSize: '0.88rem' }}>{supportedCoolingModes.length > 0 ? supportedCoolingModes.join(' / ').toUpperCase() : 'AIR / LIQUID'}</span></div>
          </div>
        </div>
      </div>

      <section className="section">
        <div className="section-title">
          Universal Profiles
          <span className="small-tag accent">{haveEnvelope ? 'PVT-CLAMPED' : 'SAFE BOUNDS'}</span>
        </div>

        <div className="profile-blade-grid" data-testid="universal-profile-blades">
          {computedBlades.map(blade => {
            const isActive = activeProfile === blade.id;
            return (
              <button
                key={blade.id}
                type="button"
                disabled={applying}
                onClick={() => setPendingProfile(blade.id)}
                className={`profile-blade ${isActive ? 'is-active' : ''}`}
                aria-pressed={isActive}
              >
                <div className="profile-blade-head">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: isActive ? 'var(--accent)' : 'var(--fg-primary)' }}>
                    <BladeIcon id={blade.id} />
                    <span className="profile-blade-name">{blade.label}</span>
                  </span>
                  <span className="hero-kpi-badge">{isActive ? 'ACTIVE' : blade.tag}</span>
                </div>
                <div style={{ fontSize: '.74rem', color: 'var(--fg-secondary)', lineHeight: 1.4 }}>
                  {blade.description}
                </div>
                <div className="profile-blade-spec">
                  {blade.freq} MHz · {voltageFixed ? `fixed ${blade.voltage} mV` : `${(blade.voltage / 1000).toFixed(2)} V`} · Tgt {blade.targetTempC}°C
                </div>
              </button>
            );
          })}
        </div>

        <div style={{ marginTop: 12, display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="button"
            className={`btn ${activeProfile === 'custom' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => { setActiveProfile('custom'); setPendingProfile(null); }}
          >
            Per-Chain Custom Sliders
          </button>
        </div>

        {pendingProfile && (() => {
          const pending = computedBlades.find(b => b.id === pendingProfile);
          if (!pending) return null;
          return (
            <div className="cp-arch-panel" style={{ padding: 16, marginTop: 14, borderLeftColor: 'var(--yellow)' }}>
              <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--yellow)', marginBottom: 8 }}>
                CONFIRM PROFILE — {pending.label}
              </div>
              <div style={{ fontSize: '.82rem', color: 'var(--fg-primary)', lineHeight: 1.5, marginBottom: 12 }}>
                Dispatch <strong>{pending.label}</strong> ({pending.freq} MHz @ {(pending.voltage / 1000).toFixed(2)} V, target {pending.targetTempC}°C)
                to the daemon profile library and live autotuner mode? All targets remain clamped inside the hardware PVT envelope.
              </div>
              <div className="standard-inline-actions">
                <button type="button" className="btn btn-primary" disabled={applying} onClick={() => { void confirmProfile(); }}>
                  {applying ? 'Applying…' : 'Apply Profile'}
                </button>
                <button type="button" className="btn btn-secondary" onClick={() => setPendingProfile(null)}>
                  Cancel
                </button>
              </div>
            </div>
          );
        })()}

        {customChains.length > 0 && (
          <div style={{ marginTop: 22 }}>
            <div className="section-title">Per-Chain Tuning</div>
            {hasPendingCustomChanges && (
              <div className="tuning-pending-bar" role="status" aria-live="polite" data-testid="tuning-pending-bar">
                <div className="tpb-msg">
                  <strong>Pending changes.</strong> Slider values differ from what is currently running on the hash boards.
                </div>
                <div className="tpb-actions">
                  <button type="button" className="btn btn-secondary" onClick={revertCustom} data-testid="tuning-revert" style={{ padding: '6px 14px' }}>
                    Revert to current
                  </button>
                </div>
              </div>
            )}
            {(voltageFixed || mixLevelsSupported || envelopeError) && (
              <div data-testid="tuning-envelope-banner" className="cp-arch-panel" style={{ padding: 10, marginBottom: 12, fontSize: '0.8rem' }}>
                {voltageFixed && <div><strong style={{ color: 'var(--accent)' }}>Voltage locked.</strong> Fixed-voltage VRM detected on this SKU.</div>}
                {mixLevelsSupported && <div><strong style={{ color: 'var(--accent)' }}>Mix-level SKU.</strong> Per-chain frequency steps follow the board envelope.</div>}
                {envelopeError && <div style={{ marginTop: 4, color: 'var(--red)' }} data-testid="tuning-envelope-error">{envelopeError}</div>}
              </div>
            )}
            <div style={{ display: 'grid', gap: 12 }}>
              {customChains.map((chain, i) => {
                const freqMin = haveEnvelope ? pvtFreqMin : 200;
                const freqMax = haveEnvelope ? pvtFreqMax : 800;
                const voltMin = haveEnvelope && pvtVoltMin > 0 ? pvtVoltMin : 7000;
                const voltMax = haveEnvelope && pvtVoltMax > 0 ? pvtVoltMax : 9500;
                return (
                  <div key={chain.id} className="cp-arch-panel" style={{ padding: 14 }}>
                    <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--accent)', marginBottom: 10 }}>
                      CHAIN #{chain.id}
                      {chains[i] && (
                        <span style={{ fontSize: '0.74rem', color: 'var(--fg-dim)', marginLeft: 12 }}>
                          Live: {formatFrequency(chains[i].frequency_mhz)} / {formatVoltage(chains[i].voltage_mv)}
                        </span>
                      )}
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
                      <div>
                        <label className="field-label">Frequency: {chain.freq} MHz</label>
                        <input
                          data-testid={`tuning-freq-slider-${i}`}
                          type="range"
                          min={freqMin}
                          max={freqMax}
                          step={haveEnvelope ? 5 : 25}
                          value={chain.freq}
                          disabled={mixLevelsSupported}
                          onChange={e => updateCustomChain(i, 'freq', Number(e.target.value))}
                          style={{ width: '100%' }}
                        />
                      </div>
                      <div>
                        <label className="field-label">
                          Voltage: {voltageFixed ? `fixed ${pvtVoltMin || chain.voltage} mV` : `${(chain.voltage / 1000).toFixed(2)} V`}
                        </label>
                        <input
                          data-testid={`tuning-volt-slider-${i}`}
                          type="range"
                          min={voltMin}
                          max={voltMax}
                          step={haveEnvelope ? 5 : 100}
                          value={voltageFixed ? (pvtVoltMin || chain.voltage) : chain.voltage}
                          disabled={voltageFixed}
                          onChange={e => updateCustomChain(i, 'voltage', Number(e.target.value))}
                          style={{ width: '100%' }}
                        />
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
            <div style={{ marginTop: 12 }}>
              <ActionButton
                label="Apply Custom Tuning"
                onClick={applyCustom}
                confirm="This will change frequency and voltage on your hash boards. Continue?"
              />
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
