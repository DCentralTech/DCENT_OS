// Fleet controller settings (E4 §3.4 / D7): the operator pins the base URL
// of their dcent-fleet-controller. Stored browser-locally (the device daemon
// knows nothing about the controller) with the same localStorage pattern as
// the fleet manual-IP pinning. Empty = the fleet page stays on the device's
// own /api/fleet endpoints (the pre-controller behavior, byte-for-byte).

import { useEffect, useState } from 'react';
import {
  getFleetControllerBase,
  normalizeFleetControllerBase,
  setFleetControllerBase,
} from '../../../api/fleetController';
import { useTranslation } from '../../../i18n/i18n';

export function FleetControllerSettings() {
  const { t } = useTranslation();
  const [base, setBase] = useState('');
  const [draft, setDraft] = useState('');
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    const configured = getFleetControllerBase();
    setBase(configured);
    setDraft(configured);
  }, []);

  const save = () => {
    setSaved(false);
    try {
      const normalized = setFleetControllerBase(draft);
      setBase(normalized);
      setDraft(normalized);
      setError('');
      setSaved(true);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Invalid controller URL.');
    }
  };

  return <>
    <div className="section-title">{t('fleet.controller.title', 'Fleet controller (batch operations host)')}</div>
    <div style={{ background: 'var(--card-bg)', border: '1px solid var(--border)', borderRadius: 'var(--radius)', padding: 16 }}>
      <p>
        {t('fleet.controller.blurb', 'Optional: base URL of a dcent-fleet-controller on your LAN. When set, the Fleet page reads its inventory, pool stats and rollout ring state instead of only this device. The controller surface is read-only — all fleet mutations still ride signed artifacts.')}
      </p>
      <label style={{ display: 'block', marginBottom: 8, fontWeight: 600 }} htmlFor="fleet-controller-base">
        {t('fleet.controller.baseLabel', 'Controller base URL')}
      </label>
      <input
        id="fleet-controller-base"
        className="ds-input"
        type="url"
        placeholder="http://192.0.2.5:8085"
        value={draft}
        onChange={(event) => { setDraft(event.target.value); setSaved(false); }}
        aria-describedby="fleet-controller-help"
        style={{ width: '100%', maxWidth: 340 }}
        data-testid="fleet-controller-base-input"
      />
      <p id="fleet-controller-help" style={{ color: 'var(--text-dim)', marginBottom: 12 }}>
        {t('fleet.controller.help', 'A bare http://host:port origin. Loopback addresses stay reachable from this page; LAN hosts require the controller to be on the same trust boundary. Leave empty to use only this device.')}
      </p>
      {error && <p role="alert" data-testid="fleet-controller-error">{error}</p>}
      {saved && (
        <p role="status" data-testid="fleet-controller-saved">
          {base
            ? t('fleet.controller.saved', 'Saved. The Fleet page will use this controller.')
            : t('fleet.controller.cleared', 'Saved. The Fleet page is back to this device only.')}
        </p>
      )}
      <p>
        {base
          ? t('fleet.controller.active', 'Current: ') + base
          : t('fleet.controller.inactive', 'Current: this device only (no controller configured).')}
      </p>
      <button
        type="button"
        className="btn btn-secondary"
        onClick={save}
        disabled={normalizeFleetControllerBaseSafe(draft) === base && draft.trim().replace(/\/+$/, '') === base}
        data-testid="fleet-controller-save"
      >
        {t('fleet.controller.save', 'Save controller URL')}
      </button>
    </div>
  </>;
}

function normalizeFleetControllerBaseSafe(value: string): string {
  try {
    return normalizeFleetControllerBase(value);
  } catch {
    return '\u0000invalid'; // never equal to a stored base — keeps Save enabled
  }
}
