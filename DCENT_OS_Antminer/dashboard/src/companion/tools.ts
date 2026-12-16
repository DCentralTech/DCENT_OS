// Companion tools — the actions the chat companion can take on the miner.
//
// Each tool maps to an EXISTING dashboard API call (which hits the daemon REST
// API), so the companion controls the miner exactly the way the UI does — no
// new privileged surface. Hardware-affecting tools are flagged `hardware:true`
// and the chat UI requires an explicit user confirmation before running them
// (safety: the firmware's "cut hash before noise" + no-surprise-actions ethos).

import { api } from '../api/client';
import { useMinerStore } from '../store/miner';
import { formatHashrate } from '../utils/format';
import { getLiveWallWatts, getPowerTelemetryLabel } from '../utils/power';
import { heaterTargetFeedback } from '../utils/heaterTarget';
import type { ToolSpec } from './llm';

export interface ToolDef {
  spec: ToolSpec;
  hardware: boolean;
  /** Human one-line summary of what running this will do (shown in the confirm prompt). */
  preview: (args: Record<string, unknown>) => string;
  run: (args: Record<string, unknown>) => Promise<string>;
}

function num(v: unknown, fallback: number): number {
  const n = typeof v === 'string' ? parseFloat(v) : (v as number);
  return Number.isFinite(n) ? n : fallback;
}

function clamp(v: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, v));
}

function stringField(record: unknown, key: string): string | null {
  if (!record || typeof record !== 'object' || !(key in record)) {
    return null;
  }
  const value = (record as Record<string, unknown>)[key];
  return typeof value === 'string' && value.length > 0 ? value : null;
}

export const TOOLS: ToolDef[] = [
  {
    spec: {
      name: 'get_miner_status',
      description: 'Read the current miner state: hashrate, chip temperature, fan speed, pool connection, accepted/rejected shares, and live wall power when available. Use this before answering questions about how the miner is doing; if power_w is null, live power is unavailable or only modeled.',
      parameters: { type: 'object', properties: {}, additionalProperties: false },
    },
    hardware: false,
    preview: () => 'Read the current miner status.',
    run: async () => {
      const s = useMinerStore.getState();
      const st = s.status;
      const chains = st?.chains ?? [];
      const temps = chains.map(c => c.temp_c).filter(t => t > 0);
      const maxTemp = temps.length ? Math.max(...temps) : null;
      const accepted = st?.accepted ?? 0;
      const rejected = st?.rejected ?? 0;
      const power = s.stats?.power ?? s.status?.power;
      const watts = getLiveWallWatts(power);
      const powerNote = getPowerTelemetryLabel(power) ?? 'Power telemetry unavailable';
      return JSON.stringify({
        mining: (st?.hashrate_ghs ?? 0) > 0,
        hashrate: formatHashrate(st?.hashrate_ghs ?? 0),
        max_chip_temp_c: maxTemp,
        pool: st?.pool?.status ?? 'unknown',
        accepted_shares: accepted,
        rejected_shares: rejected,
        power_w: watts > 0 ? Math.round(watts) : null,
        power_live: watts > 0,
        power_source: stringField(power, 'source'),
        power_source_detail: stringField(power, 'source_detail') ?? stringField(power, 'power_source_detail'),
        power_note: powerNote,
      });
    },
  },
  {
    spec: {
      name: 'lower_noise',
      description: 'Request quiet/night mode with a low fan cap. Use this for requests like "lower the noise", "make it quiet", "too loud", "night mode". Optionally request a fan PWM cap (0-30).',
      parameters: {
        type: 'object',
        properties: { max_fan_pwm: { type: 'number', description: 'Requested fan PWM cap from 0 to 30 (default 15).' } },
        additionalProperties: false,
      },
    },
    hardware: true,
    preview: (a) => {
      const cap = clamp(Math.round(num(a.max_fan_pwm, 15)), 0, 30);
      return `Enable quiet/night mode with a fan cap of PWM ${cap}.`;
    },
    run: async (a) => {
      const cap = clamp(Math.round(num(a.max_fan_pwm, 15)), 0, 30);
      const result = await api.setNightMode({ enabled: true, max_fan_pwm: cap });
      return result.message || `Quiet-hours settings saved with a PWM ${cap} cap.`;
    },
  },
  {
    spec: {
      name: 'set_quiet_mode',
      description: 'Turn quiet/night mode on or off explicitly.',
      parameters: {
        type: 'object',
        properties: { enabled: { type: 'boolean', description: 'true = quiet on, false = quiet off' } },
        required: ['enabled'], additionalProperties: false,
      },
    },
    hardware: true,
    preview: (a) => `Turn quiet/night mode ${a.enabled ? 'ON' : 'OFF'}.`,
    run: async (a) => {
      const on = Boolean(a.enabled);
      const result = await api.setNightMode({ enabled: on });
      return result.message || `Quiet-hours settings saved as ${on ? 'enabled' : 'disabled'}.`;
    },
  },
  {
    spec: {
      name: 'set_heat_output',
      description: 'Save a heater power target in watts and report whether the runtime adopted it.',
      parameters: {
        type: 'object',
        properties: { watts: { type: 'number', description: 'Target wall power in watts.' } },
        required: ['watts'], additionalProperties: false,
      },
    },
    hardware: true,
    preview: (a) => {
      const w = Math.max(0, Math.round(num(a.watts, 1000)));
      return `Set the heat output target to ${w} W.`;
    },
    run: async (a) => {
      const w = Math.max(0, Math.round(num(a.watts, 1000)));
      const result = await api.setHeaterTarget({ watts: w });
      if (result.status === 'ok' && result.saved && !result.applied_runtime && result.runtime?.message) {
        return `Power target saved. ${result.runtime.message}`;
      }
      return heaterTargetFeedback(result).message;
    },
  },
];

export const TOOL_SPECS: ToolSpec[] = TOOLS.map(t => t.spec);
export function findTool(name: string): ToolDef | undefined {
  return TOOLS.find(t => t.spec.name === name);
}

export const COMPANION_SYSTEM_PROMPT =
  "You are the DCENT_OS miner companion — a friendly, concise assistant living inside D-Central's " +
  "open-source mining firmware dashboard. You help the operator understand and control their Bitcoin " +
  "miner (a home space heater that mines Bitcoin). You can read the miner's status and take a few " +
  "actions via lower_noise, set_quiet_mode and set_heat_output. Explain that room temperature control is unavailable. " +
  "Rules: (1) Call get_miner_status before stating facts about the miner — never invent numbers. " +
  "(2) For a supported hardware change, call the matching tool. " +
  "The dashboard will ask the operator to confirm before it runs. (3) If get_miner_status returns " +
  "power_w:null, say live power telemetry is unavailable and do not estimate current watts from " +
  "modeled/source fields. (4) Keep replies short and clear. (5) Prioritize safety and quiet home " +
  "operation. The cooling policy prioritizes reducing hash before increasing fan noise. " +
  "Report quiet settings as requested and use fan feedback to assess the result. Never claim an action succeeded unless the tool " +
  "result says so.";
