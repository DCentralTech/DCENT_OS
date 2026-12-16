import React, { useState } from 'react';
import { useMinerStore } from '../../store/miner';
import { api } from '../../api/client';
import type { RoomTargetRequest, RoomThermostatStatus } from '../../api/types';

const STORAGE_KEY = 'dcent_heater_temp_source_v1';

type SourceId = 'chip' | 'xpack' | 'room';

interface SourceDef {
  id: SourceId;
  label: string;
  sub: string;
  detail: string;
}

const SOURCES: SourceDef[] = [
  { id: 'chip', label: 'Chip', sub: 'hottest chain', detail: 'Highest reported ASIC junction temperature.' },
  { id: 'xpack', label: 'XPack', sub: 'external probe', detail: 'Room reading from the paired DCENT Expansion Pack.' },
  { id: 'room', label: 'Room input', sub: 'reported reading', detail: 'Manual or Swarm room temperature for display.' },
];

const ROOM_HEAT_LABELS: Record<RoomThermostatStatus['state'], string> = {
  manual: 'Watt control',
  waiting_for_sensor: 'Waiting for room and safety readings',
  at_target: 'At setpoint',
  waiting_for_restart: 'Waiting to restart heat',
  heat_requested: 'Heat requested',
};

function readStored(): SourceId {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v && SOURCES.some(s => s.id === v)) return v as SourceId;
    if (v === 'mqtt' || v === 'ha') return 'room';
  } catch {
    /* localStorage unavailable */
  }
  return 'chip';
}

export function HeaterSensorSource() {
  const status = useMinerStore(s => s.status);
  const heater = useMinerStore(s => s.heaterStatus);
  const settings = useMinerStore(s => s.settings);
  const addToast = useMinerStore(s => s.addToast);
  const [source, setSource] = useState<SourceId>(readStored);
  const [feed, setFeed] = useState('');
  const [feeding, setFeeding] = useState(false);
  const [targetInput, setTargetInput] = useState('');
  const [savingTarget, setSavingTarget] = useState(false);

  const unit = settings.temperatureUnit === 'F' ? 'F' : 'C';
  const toUnit = (c: number) => (unit === 'F' ? (c * 9) / 5 + 32 : c);
  const toCelsius = (v: number) => (unit === 'F' ? ((v - 32) * 5) / 9 : v);
  const thermostat = heater?.room_thermostat;
  const targetC = thermostat?.target_millicelsius == null ? null : thermostat.target_millicelsius / 1_000;
  const blockedByPolicy = heater?.room_heat_holds?.some(hold => hold !== 'room_thermostat');

  const chainTemps = (status?.chains ?? [])
    .map(c => c?.temp_c)
    .filter((c): c is number => typeof c === 'number' && Number.isFinite(c) && c > 0);
  const chipC = chainTemps.length ? Math.max(...chainTemps) : null;
  const roomC = typeof heater?.room_temp_c === 'number' && Number.isFinite(heater.room_temp_c)
    ? heater.room_temp_c
    : null;
  const roomSource = heater?.room_temp_source;

  const available: Record<SourceId, number | null> = {
    chip: chipC,
    xpack: roomSource === 'bridge' ? roomC : null,
    room: roomSource !== 'bridge' ? roomC : null,
  };

  const active = SOURCES.find(s => s.id === source) ?? SOURCES[0];
  const activeReading = available[active.id];
  const roomAgeS = heater?.room_temp_age_ms == null
    ? heater?.room_temp_age_s
    : Math.floor(heater.room_temp_age_ms / 1_000);
  const roomAgeLabel = active.id !== 'chip' && roomAgeS != null && Number.isFinite(roomAgeS) && roomAgeS >= 0
    ? ` · ${roomAgeS}s old`
    : '';
  const description = active.id === 'room' && roomSource === 'manual'
    ? 'manual reading'
    : active.id === 'room' && roomSource === 'swarm' ? 'Swarm reading' : active.sub;

  const select = (id: SourceId) => {
    setSource(id);
    try {
      localStorage.setItem(STORAGE_KEY, id);
    } catch {
      /* non-fatal */
    }
  };

  const submitRoomTemp = async () => {
    const v = feed.trim() ? Number(feed) : Number.NaN;
    if (!Number.isFinite(v)) {
      addToast('Enter a valid room temperature', 'warning');
      return;
    }
    const tempC = toCelsius(v);
    if (tempC < 0 || tempC > 80) {
      addToast(`Enter a temperature from ${toUnit(0)} to ${toUnit(80)}°${unit}`, 'warning');
      return;
    }
    setFeeding(true);
    try {
      await api.setRoomTemp({ temp_c: Math.round(tempC * 10) / 10 });
      addToast(`Room temperature recorded at ${v.toFixed(1)}°${unit}`, 'success');
      setFeed('');
    } catch {
      addToast('Failed to send room temperature to the daemon', 'error');
    } finally {
      setFeeding(false);
    }
  };

  const saveRoomTarget = async (request: RoomTargetRequest) => {
    setSavingTarget(true);
    try {
      const result = await api.setRoomTarget(request);
      useMinerStore.setState(current => current.heaterStatus
        ? { heaterStatus: { ...current.heaterStatus, room_thermostat: result.room_thermostat } }
        : {});
      setTargetInput('');
    } catch {
      addToast('Failed to change room setpoint', 'error');
    } finally {
      setSavingTarget(false);
    }
  };

  const submitRoomTarget = () => {
    const c = targetInput.trim() ? toCelsius(Number(targetInput)) : Number.NaN;
    if (!Number.isFinite(c) || c < 5 || c > 35) {
      addToast(`Enter a setpoint from ${toUnit(5)} to ${toUnit(35)}°${unit}`, 'warning');
      return;
    }
    void saveRoomTarget({ mode: 'setpoint', target_c: Math.round(c * 10) / 10 });
  };

  return (
    // Kit `nest-sensor` (HeaterMode.jsx:21-51 / styles.css:2732). Dual-classed
    // with the production `heater-sensor*` hooks the loaded skin already pins,
    // so the coordinator skin can also address the canonical kit classes.
    <div className="heater-sensor nest-sensor" role="group" aria-label="Input temperature source">
      <div className="heater-sensor-head nest-sensor-head">
        <span className="heater-sensor-eyebrow nest-sensor-eyebrow">Input from</span>
        {activeReading != null ? (
          <strong className="heater-sensor-value nest-sensor-value" aria-live="polite">
            {toUnit(activeReading).toFixed(1)}
            <small>°{unit}</small>
          </strong>
        ) : (
          <strong className="heater-sensor-value heater-sensor-value--na nest-sensor-value" aria-live="polite">
            —<small>°{unit}</small>
          </strong>
        )}
        <span className="heater-sensor-active nest-sensor-active">
          {active.label} · {activeReading == null ? 'no recent reading' : description + roomAgeLabel}
        </span>
      </div>
      <div className="heater-sensor-tabs nest-sensor-tabs">
        {SOURCES.map(s => {
          const hasReading = available[s.id] != null;
          const isActive = source === s.id;
          return (
            <button
              key={s.id}
              type="button"
              className={`heater-sensor-tab nest-sensor-tab${isActive ? ' is-active active' : ''}${hasReading ? '' : ' is-unpaired unavail'}`}
              onClick={() => select(s.id)}
              aria-pressed={isActive}
              data-tooltip={s.detail}
            >
              <span>{s.label}</span>
              {!hasReading && <small>no reading</small>}
            </button>
          );
        })}
      </div>

      {source === 'room' && (
        <div className="heater-sensor-feed">
          <p className="heater-sensor-feed-note">
            Record a room reading for display.
          </p>
          <div className="heater-sensor-feed-row">
            <input
              className="heater-sensor-feed-input"
              type="number"
              step="0.1"
              inputMode="decimal"
              placeholder={`Room °${unit}`}
              value={feed}
              aria-label={`Room temperature in °${unit}`}
              onChange={e => setFeed(e.target.value)}
              onKeyDown={e => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void submitRoomTemp();
                }
              }}
            />
            <button
              type="button"
              className="heater-sensor-feed-btn"
              onClick={() => void submitRoomTemp()}
              disabled={feeding || feed.trim() === ''}
            >
              {feeding ? 'Sending…' : 'Record'}
            </button>
          </div>
        </div>
      )}
      {thermostat && (
        <form className="heater-sensor-feed" onSubmit={event => {
          event.preventDefault();
          submitRoomTarget();
        }}>
          <label className="heater-sensor-feed-note" htmlFor="heater-room-target">Room setpoint</label>
          <p className="heater-sensor-feed-note" aria-live="polite">
            {targetC != null && `${toUnit(targetC).toFixed(1)}°${unit} · `}{ROOM_HEAT_LABELS[thermostat.state]}
            {thermostat.state === 'heat_requested' && blockedByPolicy && ' · Held asleep by another policy'}
          </p>
          <div className="heater-sensor-feed-row">
            <input
              id="heater-room-target"
              className="heater-sensor-feed-input"
              type="number"
              step="0.1"
              inputMode="decimal"
              placeholder={`Target °${unit}`}
              value={targetInput}
              onChange={event => setTargetInput(event.target.value)}
            />
            <button type="submit" className="heater-sensor-feed-btn" disabled={savingTarget || !targetInput.trim()}>
              Set target
            </button>
            {targetC != null && (
              <button type="button" className="heater-sensor-feed-btn" disabled={savingTarget}
                onClick={() => void saveRoomTarget({ mode: 'manual' })}>
                Use watts
              </button>
            )}
          </div>
          <p className="heater-sensor-feed-note">Uses the paired XPack room probe. Resets when the daemon restarts.</p>
        </form>
      )}
    </div>
  );
}
