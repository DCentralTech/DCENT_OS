// W9-D2 G7 — Qualification-receipts consent pane.
//
// The consent-shaped UX over the EXISTING opt-in mechanism: it renders
// the live state from the device's read-only consent route
// (GET /api/telemetry/consent — always answers on an image carrying the
// feature) and performs the documented two-step local opt-in through
// the EXISTING config surface (POST /api/config with the
// [telemetry.qualification] table — the same act the Tester Guide §2
// describes). No new egress (one read-only GET + the existing config
// POST on an explicit human Apply), no new authority: with telemetry
// fully ON the device still initiates nothing, and receipts never feed
// any control decision.
//
// Truthfulness law: the pane only ever SENDS shapes the device's strict
// consent parser accepts (`enabled`, `classes` ⊆ the four enableable
// classes, `health_tier` 0|1|2, `transmit: {enabled}` — any unknown
// key/class refuses the whole subsystem), and it only ever SHOWS what
// the device really answered. If the device's config surface refuses
// the write (images that do not admit the `[telemetry]` section answer
// 400 "Disallowed config keys"), the refusal is surfaced verbatim and
// the live state above stays authoritative — the pane never pretends
// consent changed. All copy flows through t() (five-locale parity,
// zero dead keys — the j6r discipline).

import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../../../api/client';
import type { TelemetryConsentResponse } from '../../../api/types';
import { useTranslation } from '../../../i18n/i18n';
import { useMinerStore } from '../../../store/miner';
import { InfoDot } from '../../common/Tooltip';

// Mirrors ENABLEABLE_CLASSES (telemetry_receipts.rs) — `tuning_convergence`
// is reserved and rendered as an explicitly disabled row, never sent.
const ENABLEABLE_CLASSES = ['boot_witness', 'update_transition', 'mining_health', 'fault'] as const;

type ConsentDraft = {
  enabled: boolean;
  classes: string[];
  healthTier: number;
  transmit: boolean;
};

function draftFromResponse(res: TelemetryConsentResponse): ConsentDraft {
  return {
    enabled: res.collect_enabled,
    // A strict-parse refusal keeps the previous (default-off) consent;
    // seed the draft with the classes the device actually holds.
    classes: res.classes.length > 0 ? res.classes.filter(c => (ENABLEABLE_CLASSES as readonly string[]).includes(c)) : ['boot_witness'],
    healthTier: res.health_tier,
    transmit: res.transmit_enabled,
  };
}

export function TelemetryConsentTab() {
  const { t } = useTranslation();
  const addAlert = useMinerStore(s => s.addAlert);
  const [consent, setConsent] = useState<TelemetryConsentResponse | null>(null);
  const [featureAbsent, setFeatureAbsent] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draft, setDraft] = useState<ConsentDraft | null>(null);
  const [applying, setApplying] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string>('');

  const refresh = useCallback(async () => {
    setLoadError(null);
    setFeatureAbsent(false);
    try {
      const res = await api.getTelemetryConsent();
      setConsent(res);
      setDraft(draftFromResponse(res));
    } catch (err) {
      const status = (err as { status?: number }).status;
      if (status === 404) {
        setFeatureAbsent(true);
      } else {
        setLoadError(err instanceof Error ? err.message : String(err));
      }
      setConsent(null);
      setDraft(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const applyDraft = useCallback(async (next: ConsentDraft) => {
    setApplying(true);
    setStatusMessage('');
    try {
      // EXACTLY the strict-parse shape the device accepts — nothing
      // else rides along (an unknown key refuses the whole subsystem).
      // `transmit` is sent only when ON; when absent the parser
      // defaults it OFF, which is the honest "step 2 not given".
      const qualification: Record<string, unknown> = {
        enabled: next.enabled,
        classes: next.enabled ? next.classes : [],
        health_tier: next.healthTier,
      };
      if (next.transmit) {
        qualification.transmit = { enabled: true };
      }
      await api.updateConfig({ telemetry: { qualification } });
      // Re-fetch to show the LIVE device state, not the draft. The
      // telemetry sampler re-reads the live config table on every
      // tick and on every telemetry API call, so an accepted write
      // applies without a reboot (the config POST's generic
      // "restart required" message does not gate telemetry consent).
      await refresh();
      setStatusMessage(t('receipts.applied'));
    } catch (err) {
      // A refusal (e.g. an image whose config surface does not admit
      // the `[telemetry]` section answers 400 with its reason) is the
      // device's real answer — surface it verbatim, never paraphrase
      // it into a success. The live state stays authoritative.
      const message = err instanceof Error ? err.message : String(err);
      setStatusMessage(`${t('receipts.applyFailed')} ${message}`);
      addAlert('warning', `${t('receipts.applyFailed')} ${message}`);
    } finally {
      setApplying(false);
    }
  }, [addAlert, refresh, t]);

  const toggleClass = (cls: string, on: boolean) => {
    setDraft(prev => {
      if (!prev) return prev;
      const classes = on
        ? [...new Set([...prev.classes, cls])]
        : prev.classes.filter(c => c !== cls);
      return { ...prev, classes };
    });
  };

  const cardStyle: React.CSSProperties = {
    background: 'var(--card-bg)', borderRadius: 'var(--radius)',
    padding: 16, border: '1px solid var(--border)',
  };
  const rowStyle: React.CSSProperties = {
    display: 'flex', alignItems: 'center', gap: 6, marginBottom: 8,
  };
  const labelStyle: React.CSSProperties = {
    fontSize: '0.75rem', color: 'var(--text-dim)',
  };

  return (
    <>
      <div className="section">
        <div className="section-title">{t('receipts.title')}</div>
        <div style={cardStyle}>
          <p style={{ marginTop: 0, color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
            {t('receipts.subtitle')}
          </p>
          <ul style={{ margin: '0 0 0 18px', padding: 0, color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
            <li>{t('receipts.law1')}</li>
            <li>{t('receipts.law2')}</li>
            <li>{t('receipts.law3')}</li>
          </ul>

          {featureAbsent && (
            <div role="alert" style={{ marginTop: 12, padding: 10, border: '1px solid var(--border)', borderRadius: 8 }}>
              {t('receipts.featureAbsent')}
            </div>
          )}
          {loadError && (
            <div role="alert" style={{ marginTop: 12, padding: 10, border: '1px solid var(--border)', borderRadius: 8 }}>
              {t('receipts.loading')} — {loadError}
            </div>
          )}
          {!consent && !featureAbsent && !loadError && (
            <div role="status" style={{ marginTop: 12 }}>{t('receipts.loading')}…</div>
          )}

          {consent && (
            <>
              {consent.error && (
                <div role="alert" aria-live="polite" style={{
                  marginTop: 12, padding: 10, borderRadius: 8,
                  border: '1px solid var(--accent, #FAA500)',
                }}>
                  <strong>{t('receipts.error')}:</strong> {consent.error}
                </div>
              )}
              {consent.warning && (
                <div role="alert" aria-live="polite" style={{
                  marginTop: 12, padding: 10, borderRadius: 8,
                  border: '1px solid var(--accent, #FAA500)',
                }}>
                  {consent.warning}
                </div>
              )}

              <h4 style={{ marginBottom: 8 }}>{t('receipts.state')}</h4>
              <div style={rowStyle}>
                <span style={labelStyle}>{t('receipts.collect')}:</span>
                <strong>{consent.collect_enabled ? t('receipts.on') : t('receipts.off')}</strong>
              </div>
              <div style={rowStyle}>
                <span style={labelStyle}>{t('receipts.transmit')}:</span>
                <strong>{consent.transmit_enabled ? t('receipts.on') : t('receipts.off')}</strong>
                <span style={labelStyle}>· {t('receipts.routeExposed')}:</span>
                <strong>{consent.route_exposed ? t('receipts.on') : t('receipts.off')}</strong>
              </div>
              <div style={rowStyle}>
                <span style={labelStyle}>{t('receipts.spoolRoot')}:</span>
                <code>{consent.spool_root}</code>
              </div>
              <div style={rowStyle}>
                <span style={labelStyle}>{t('receipts.devicePubkey')}</span>
                <InfoDot term="telemetry_device_receipt_pubkey" label={t('receipts.devicePubkey')} />
              </div>
              <div style={{ marginBottom: 8 }}>
                <code style={{ fontSize: '0.75rem', wordBreak: 'break-all' }}>
                  {consent.device_receipt_pubkey || '—'}
                </code>
                <div style={labelStyle}>{t('receipts.devicePubkeyHelp')}</div>
              </div>
            </>
          )}
        </div>
      </div>

      {consent && draft && (
        <div className="section">
          <div className="section-title">{t('receipts.consentTitle')}</div>
          <div style={cardStyle}>
            {/* Step 1 — collect-consent (local files only). */}
            <fieldset style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 12, marginBottom: 12 }}>
              <legend style={{ padding: '0 6px', fontSize: '0.8rem' }}>
                {t('receipts.step1')}
              </legend>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
                <input
                  type="checkbox"
                  checked={draft.enabled}
                  onChange={e => setDraft({ ...draft, enabled: e.target.checked })}
                />
                {t('receipts.collectLabel')}
              </label>
              <div style={{ ...labelStyle, marginBottom: 6 }}>{t('receipts.classes')}:</div>
              <div role="group" aria-label={t('receipts.classes')} style={{ display: 'grid', gap: 6, marginLeft: 8 }}>
                {ENABLEABLE_CLASSES.map(cls => (
                  <label key={cls} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <input
                      type="checkbox"
                      checked={draft.classes.includes(cls)}
                      onChange={e => toggleClass(cls, e.target.checked)}
                    />
                    {t(`receipts.class.${cls}`)}
                  </label>
                ))}
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, opacity: 0.55 }}>
                  <input type="checkbox" checked={false} disabled aria-disabled="true" />
                  {t('receipts.class.tuning_convergence')} ({t('receipts.reservedClass')})
                </label>
              </div>
              <div style={{ ...rowStyle, marginTop: 10, marginBottom: 0 }}>
                <label htmlFor="telemetry-health-tier" style={labelStyle}>
                  {t('receipts.tier')}
                </label>
                <select
                  id="telemetry-health-tier"
                  value={draft.healthTier}
                  onChange={e => setDraft({ ...draft, healthTier: Number(e.target.value) })}
                >
                  <option value={0}>{t('receipts.tier0')}</option>
                  <option value={1}>{t('receipts.tier1')}</option>
                  <option value={2}>{t('receipts.tier2')}</option>
                </select>
              </div>
            </fieldset>

            {/* Step 2 — transmit-consent: a SEPARATE, visually distinct
                control (never a sub-toggle of step 1). */}
            <fieldset style={{
              border: `1px solid ${draft.transmit ? 'var(--accent, #FAA500)' : 'var(--border)'}`,
              borderRadius: 8, padding: 12,
            }}>
              <legend style={{ padding: '0 6px', fontSize: '0.8rem' }}>
                {t('receipts.step2')}
              </legend>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <input
                  type="checkbox"
                  checked={draft.transmit}
                  onChange={e => setDraft({ ...draft, transmit: e.target.checked })}
                />
                {t('receipts.transmitLabel')}
              </label>
            </fieldset>

            <div style={{ display: 'flex', gap: 8, marginTop: 12, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={applying || (draft.enabled && draft.classes.length === 0)}
                onClick={() => void applyDraft(draft)}
              >
                {t('receipts.apply')}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={applying || (!consent.collect_enabled && !consent.transmit_enabled)}
                onClick={() => void applyDraft({ enabled: false, classes: [], healthTier: draft.healthTier, transmit: false })}
              >
                {t('receipts.disableAll')}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={applying}
                onClick={() => void refresh()}
              >
                {t('receipts.refresh')}
              </button>
            </div>
            <div style={{ ...labelStyle, marginTop: 10 }}>
              {t('receipts.applyNote')}
            </div>
            <div role="status" aria-live="polite" style={{ marginTop: 10, fontSize: '0.85rem' }}>
              {statusMessage}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
