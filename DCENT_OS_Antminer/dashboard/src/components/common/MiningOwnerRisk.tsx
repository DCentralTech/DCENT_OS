import { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { MiningOwnerView } from '../../api/types';

export function MiningOwnerRisk() {
  const [view, setView] = useState<MiningOwnerView | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let mounted = true;
    void api.getMiningOwnerRisk().then(result => {
      if (mounted) setView(result);
    }).catch(() => { /* Older releases have no device-specific disclosure. */ });
    return () => { mounted = false; };
  }, []);

  if (!view) return null;
  if (!view.available) return <p>{view.reason ?? 'Mining-route evidence is unavailable.'}</p>;
  const { scope, disclosure, covered, acknowledged } = view;
  const action = acknowledged ? '--revoke-crash-cut-gap' : '--accept-crash-cut-gap';
  async function confirm() {
    if (!disclosure) return;
    setPending(true);
    setError('');
    try {
      setView(await api.changeMiningOwnerRisk(action, disclosure));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not save this owner decision.');
    } finally {
      setPending(false);
    }
  }

  return (
    <section aria-label="Mining route">
      <h3>Mining route</h3>
      <p>{scope.release.channel} · {scope.release.evidence_class} · {scope.release.board_target} · PCB {scope.release.revision}</p>
      <dl>
        <dt>Device</dt><dd>{scope.device}</dd>
        <dt>Route</dt><dd>{scope.release.install_route} · {scope.release.dispatch} · {scope.release.energizing_owner}</dd>
        <dt>Image SHA-256</dt><dd style={{ overflowWrap: 'anywhere' }}>{scope.release.image_sha256}</dd>
      </dl>
      {!covered && <>
        <p>{scope.risk}</p>
        <p>{acknowledged ? 'Acknowledged for this device and image.' : 'Mining is waiting for the owner to acknowledge this risk.'}</p>
        {!disclosure && <p>Sign in as the device owner to change this decision.</p>}
        <button type="button" disabled={pending || !disclosure} onClick={() => void confirm()}>{action}</button>
      </>}
      {error && <p role="alert">{error}</p>}
    </section>
  );
}
