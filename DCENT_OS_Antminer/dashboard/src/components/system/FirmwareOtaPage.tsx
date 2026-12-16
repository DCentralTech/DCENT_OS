import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../../api/client';
import { useMinerStore } from '../../store/miner';
import type {
  FirmwareUploadResponse,
  RollbackTargetsResponse,
  SystemUpgradeStatusResponse,
} from '../../api/types';
import { ChannelUpdatePanel } from '../advanced/ChannelUpdatePanel';
import { UpgradeStatusPanel } from '../common/UpgradeStatusPanel';
import { RollbackPanel } from '../restore-to-stock/RollbackPanel';

function normalizeSlotName(slot: string | null | undefined): 'A' | 'B' | null {
  if (!slot) return null;
  const s = slot.trim().toUpperCase();
  if (s === 'A' || s === '0' || s.endsWith('_A') || s.includes('SLOT A') || s.includes('SLOTA')) return 'A';
  if (s === 'B' || s === '1' || s.endsWith('_B') || s.includes('SLOT B') || s.includes('SLOTB')) return 'B';
  return null;
}

export function FirmwareOtaPage() {
  const systemInfo = useMinerStore(s => s.systemInfo);
  const status = useMinerStore(s => s.status);
  const addToast = useMinerStore(s => s.addToast);

  const [upgradeStatus, setUpgradeStatus] = useState<SystemUpgradeStatusResponse | null>(null);
  const [rollbackTargets, setRollbackTargets] = useState<RollbackTargetsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [uploadPct, setUploadPct] = useState<number | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState<FirmwareUploadResponse | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const [upg, rb] = await Promise.all([
        api.getSystemUpgradeStatus().catch(() => null),
        api.getRollbackTargets().catch(() => null),
      ]);
      setUpgradeStatus(upg);
      setRollbackTargets(rb);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleCapsuleFile = async (file: File | null | undefined) => {
    if (!file) return;
    setUploading(true);
    setUploadPct(0);
    setUploadError(null);
    setUploadResult(null);
    try {
      const res = await api.uploadFirmware({
        file,
        apply: false,
        onProgress: pct => setUploadPct(Math.round(pct)),
      });
      setUploadResult(res);
      addToast(`Capsule verified/staged: ${file.name}`, 'success');
      await refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Capsule upload failed';
      setUploadError(msg);
      addToast(msg, 'error');
    } finally {
      setUploading(false);
    }
  };

  const activeSlot = normalizeSlotName(upgradeStatus?.boot_slot);
  const fwVersion = systemInfo?.version || status?.firmware_version || '—';
  const boardTarget = rollbackTargets?.board_target || systemInfo?.board || systemInfo?.platform_key || 'auto-detected';
  const topology = rollbackTargets?.storage_topology || 'auto';
  const bootcount = upgradeStatus?.bootcount ?? '0';
  const bootlimit = upgradeStatus?.bootlimit ?? '3';
  const primaryRollback = rollbackTargets?.targets?.[0] ?? null;

  // 5-Rung Cryptographic Proof Ladder (honest state from daemon + upload response)
  const rung1Uploaded = Boolean(uploadResult) || (upgradeStatus?.staged_package_count ?? 0) > 0 || upgradeStatus?.state === 'validated_or_staged' || upgradeStatus?.state === 'pending_boot_commit';
  const rung2Verified = Boolean(uploadResult && (uploadResult.status === 'ok' || uploadResult.staged_path)) || upgradeStatus?.state === 'validated_or_staged' || upgradeStatus?.state === 'pending_boot_commit';
  const rung3Preflight = Boolean(uploadResult && uploadResult.status === 'ok') || upgradeStatus?.state === 'pending_boot_commit';
  const rung4Scheduled = upgradeStatus?.state === 'pending_boot_commit' || Boolean(upgradeStatus?.upgrade_stage);
  const rung5Committed = upgradeStatus?.state === 'idle' && !upgradeStatus?.upgrade_stage && bootcount === '0';

  const rungs = [
    { num: '01', label: 'UPLOADED', pass: rung1Uploaded, active: uploading },
    { num: '02', label: 'ED25519 VERIFIED', pass: rung2Verified, active: false },
    { num: '03', label: 'PREFLIGHT OK', pass: rung3Preflight, active: false },
    { num: '04', label: 'SLOT SCHEDULED', pass: rung4Scheduled, active: upgradeStatus?.state === 'validated_or_staged' },
    { num: '05', label: 'BOOT COMMITTED', pass: rung5Committed, active: upgradeStatus?.state === 'pending_boot_commit' },
  ];

  return (
    <div className="page-content" data-testid="firmware-ota-page">
      <div className="page-hero-strip">
        <div className="page-hero-summary">
          <div className="page-hero-eyebrow">CRYPTOGRAPHIC OTA &amp; PARTITION CUSTODY</div>
          <div className="page-hero-title">Firmware &amp; A/B Slots</div>
          <div className="page-hero-stat">DCENT_OS {fwVersion}</div>
          <div className="page-hero-substat">
            Target: <strong>{boardTarget}</strong> · Topology: <strong>{topology}</strong>
          </div>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'flex-end', justifyContent: 'center' }}>
          <span className={`ota-sig-badge ${upgradeStatus?.state === 'pending_boot_commit' ? 'is-warn' : ''}`}>
            ED25519 SIGNATURE GATE · {upgradeStatus?.state === 'pending_boot_commit' ? 'COMMIT PENDING' : 'ENFORCED'}
          </span>
          <button type="button" className="btn btn-secondary" onClick={() => { void refresh(); }} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh Slot Telemetry'}
          </button>
        </div>
      </div>

      {/* Visual Dual-Slot Partition Bar */}
      <section className="section">
        <div className="section-title">
          Boot Partition &amp; Watchdog Map
          <span className="small-tag">{activeSlot ? `ACTIVE SLOT ${activeSlot}` : topology.toUpperCase()}</span>
        </div>
        <div className="ota-slot-grid" data-testid="ota-slot-visualizer">
          {(['A', 'B'] as const).map(slot => {
            const isActive = activeSlot === slot || (activeSlot === null && slot === 'A');
            const standbyLabel = primaryRollback
              ? `${primaryRollback.kind.replace(/_/g, ' ')} (${primaryRollback.state.replace(/_/g, ' ')})`
              : 'Standby partition';
            return (
              <div key={slot} className={`ota-slot-card ${isActive ? 'is-active' : 'is-standby'}`}>
                <div className="ota-slot-head">
                  <span className="ota-slot-name">SLOT {slot}</span>
                  <span className="hero-kpi-badge" style={{ color: isActive ? 'var(--term-green)' : 'var(--accent)', borderColor: isActive ? 'rgba(0,255,65,.35)' : 'var(--accent-border)' }}>
                    {isActive ? (upgradeStatus?.state === 'pending_boot_commit' ? 'ACTIVE · PROBATION' : 'ACTIVE · COMMITTED') : 'STANDBY / ROLLBACK'}
                  </span>
                </div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '.76rem', color: 'var(--fg-primary)' }}>
                  {isActive ? `Running DCENT_OS ${fwVersion}` : standbyLabel}
                </div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '.7rem', color: 'var(--fg-secondary)' }}>
                  {isActive
                    ? `Watchdog: ARMED (${bootcount}/${bootlimit} boot fails) · Stage: ${upgradeStatus?.upgrade_stage ?? 'committed'}`
                    : primaryRollback?.reason || 'Use Rollback below to verify receipt & switch atomically.'}
                </div>
              </div>
            );
          })}
        </div>

        {/* 5-Rung Cryptographic Proof Ladder */}
        <div className="ota-proof-ladder" data-testid="ota-proof-ladder" aria-label="5-rung OTA proof ladder">
          {rungs.map(rung => (
            <div key={rung.num} className={`ota-rung ${rung.pass ? 'is-pass' : rung.active ? 'is-active' : ''}`}>
              <div style={{ opacity: 0.7 }}>RUNG {rung.num}</div>
              <div style={{ marginTop: 3 }}>{rung.label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Local Signed Capsule Drag-Drop Verification / Staging */}
      <section className="section">
        <div className="section-title">
          Local Signed Capsule Upload
          <span className="small-tag">VERIFY &amp; STAGE (.tar.gz / .swu / .bmu)</span>
        </div>
        <div
          className={`cp-arch-panel ${dragActive ? 'cp-arch-panel--green' : ''}`}
          style={{ padding: 16 }}
          onDragOver={e => { e.preventDefault(); setDragActive(true); }}
          onDragLeave={() => setDragActive(false)}
          onDrop={e => {
            e.preventDefault();
            setDragActive(false);
            void handleCapsuleFile(e.dataTransfer.files?.[0]);
          }}
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
            <div>
              <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, fontSize: '.82rem', color: 'var(--fg-primary)' }}>
                Drop signed DCENT_OS capsule here or choose a file
              </div>
              <div style={{ fontSize: '.74rem', color: 'var(--fg-secondary)', marginTop: 4 }}>
                Uploads in verify-only staging mode (<code>apply=false</code>): dcentrald verifies Ed25519 signature,
                SHA-256 digest, and board preflight before any slot write is armed.
              </div>
            </div>
            <label className="btn btn-primary" style={{ cursor: uploading ? 'wait' : 'pointer' }}>
              {uploading ? `Uploading ${uploadPct ?? 0}%…` : 'Select Capsule'}
              <input
                type="file"
                accept=".tar.gz,.tgz,.swu,.bmu,.bin,.img"
                disabled={uploading}
                style={{ display: 'none' }}
                onChange={e => { void handleCapsuleFile(e.target.files?.[0]); e.target.value = ''; }}
              />
            </label>
          </div>
          {uploading && uploadPct != null && (
            <div className="hero-kpi-gauge" style={{ marginTop: 10 }}>
              <div className="hero-kpi-gauge-fill" style={{ width: `${uploadPct}%` }} />
            </div>
          )}
          {uploadError && (
            <div style={{ marginTop: 10, color: 'var(--red)', fontFamily: 'var(--font-mono)', fontSize: '.76rem' }}>
              REJECTED: {uploadError}
            </div>
          )}
          {uploadResult && (
            <div style={{ marginTop: 10, color: 'var(--term-green)', fontFamily: 'var(--font-mono)', fontSize: '.76rem' }}>
              STAGED: {uploadResult.message || 'Capsule passed upload preflight.'}
            </div>
          )}
        </div>
      </section>

      {/* Signed Release Channel Updater */}
      <section className="section">
        <div className="section-title">Signed Release Channel Feed</div>
        <ChannelUpdatePanel />
      </section>

      {/* Adjacent Instant Rollback & Read-Only Upgrade Status */}
      <section className="section">
        <div className="section-title">Instant A/B Rollback &amp; Recovery Rail</div>
        <RollbackPanel />
      </section>

      <section className="section">
        <div className="section-title">Upgrade State &amp; Staged Package Ledger</div>
        <UpgradeStatusPanel />
      </section>
    </div>
  );
}
