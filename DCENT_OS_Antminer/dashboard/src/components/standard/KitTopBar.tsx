import { fundContributeUrl } from '../../utils/links';
// KitTopBar — structural recreation of the design-kit's
// `ui_kits/dashboard/TopBar.jsx`, fed by REAL health/store data and with
// every production topbar capability preserved.
//
// Kit reference: ui_kits/dashboard/TopBar.jsx:
//   <div className="topbar">
//     <div className="topbar-left">
//        <span className="chip info live"><span className="dot"/>Mining</span>
//        HR pill (HR · value · TH/s)
//        <span className="chip neutral"><span className="dot"/>REST · 2s</span>
//     </div>
//     <div className="topbar-right">
//        Help desk · Documentation links · divider · clock · refresh · config icon
//     </div>
//   </div>
//
// Production additions kept (no capability lost): the mobile-menu button,
// the center page-context title/description, the DonatingIndicator chip,
// FindMyMiner, and the ModePillSwitch. The Mining/REST chips reflect REAL
// dashboard-health state (truth contract: "connecting" ≠ "connected").
import React, { useEffect, useState } from 'react';
import { useMinerStore } from '../../store/miner';
import { getLiveWallWatts } from '../../utils/power';
import { DonatingIndicator } from '../common/DonatingIndicator';
import { FindMyMiner } from '../common/FindMyMiner';
import { ModePillSwitch } from '../common/ModePillSwitch';
import { TransportChip } from '../common/TransportChip';

function chipToneClass(tone: string): string {
  if (tone === 'success') return 'success';
  if (tone === 'warning') return 'warning';
  if (tone === 'danger') return 'danger';
  return 'neutral';
}

// Self-contained UTC clock for the kit `.topbar-refresh` slot. The kit shows
// "HH:MM:SS UTC"; the `::before` rule in the skin paints the green pulse dot.
function TopbarClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);
  const stamp = now.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  });
  return <time className="topbar-refresh" dateTime={now.toISOString()} title="UTC clock">{stamp} UTC</time>;
}

export interface KitTopBarProps {
  pageTitle: string;
  pageDescription: string;
  /** REAL miner state chip (label + tone) from useDashboardHealth. */
  minerState: { label: string; tone: string };
  /** REAL formatted live hashrate (value + unit) for the HR pill. */
  hashrateValue: string;
  hashrateUnit: string;
  showHashrate: boolean;
  mobileMenuOpen: boolean;
  onToggleMobileMenu: () => void;
  onOpenSearch: () => void;
  onOpenConfig: () => void;
  onRefreshStatus: () => Promise<void>;
  sidebarId: string;
}

export function KitTopBar(props: KitTopBarProps) {
  const [refreshing, setRefreshing] = useState(false);
  const status = useMinerStore(s => s.status);
  const systemInfo = useMinerStore(s => s.systemInfo);
  const setCurrentPage = useMinerStore(s => s.setCurrentPage);
  const consoleDrawerOpen = useMinerStore(s => s.consoleDrawerOpen);
  const toggleConsoleDrawer = useMinerStore(s => s.toggleConsoleDrawer);
  const setShortcutHudOpen = useMinerStore(s => s.setShortcutHudOpen);

  const watts = getLiveWallWatts(status?.power);
  const hashrateThs = (status?.hashrate_ghs ?? 0) / 1000;
  const liveJth = watts > 0 && hashrateThs > 0 ? watts / hashrateThs : null;
  const fwVersion = systemInfo?.version || status?.firmware_version || '';
  const hwTag = [systemInfo?.model, systemInfo?.hardware?.hb_type, systemInfo?.platform_key]
    .filter(Boolean)
    .join(' · ');

  const triggerRefresh = async () => {
    setRefreshing(true);
    try {
      await props.onRefreshStatus();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="topbar">
      <div className="topbar-left">
        <button
          type="button"
          onClick={props.onToggleMobileMenu}
          aria-expanded={props.mobileMenuOpen}
          aria-controls={props.sidebarId}
          aria-label={props.mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
          className="mobile-menu-btn icon-btn"
        >
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M3 5h14M3 10h14M3 15h14" />
          </svg>
        </button>
        <span
          className={`chip live ${chipToneClass(props.minerState.tone)}`}
          title={props.minerState.label}
        >
          <span className="dot" aria-hidden="true" />
          {props.minerState.label}
        </span>
        <div className="topbar-telem-pill" data-testid="topbar-telemetry-pill">
          <span style={{ color: 'var(--accent)' }}>
            {props.showHashrate ? `${props.hashrateValue} ${props.hashrateUnit}` : '—'}
          </span>
          <span className="sep" aria-hidden="true">·</span>
          <span>{watts > 0 ? `${Math.round(watts)} W` : '— W'}</span>
          <span className="sep" aria-hidden="true">·</span>
          <span style={{ color: 'var(--green)' }}>
            {liveJth != null ? `${liveJth.toFixed(1)} J/TH` : '— J/TH'}
          </span>
        </div>
        <TransportChip className="chip" dotClassName="dot" />
        <button
          type="button"
          className="topbar-slot-chip"
          onClick={() => setCurrentPage('system/firmware')}
          data-tip="Open Firmware, A/B Slots, and Cryptographic OTA verification"
          aria-label="Open Firmware and A/B Slots"
        >
          <span>OTA · {fwVersion ? `v${fwVersion.replace(/^v/i, '')}` : 'SLOTS'}</span>
        </button>
      </div>

      <div className="topbar-center">
        <div className="page-context-title">{props.pageTitle}</div>
        <div className="page-context-copy">{hwTag || props.pageDescription}</div>
      </div>

      <div className="topbar-right">
        <button
          type="button"
          className="topbar-link"
          style={{ background: 'transparent', border: 0, padding: 0, font: 'inherit' }}
          onClick={props.onOpenSearch}
          aria-label="Search pages and glossary"
          data-tip="Command Palette (Ctrl+K)"
        >
          Cmd <kbd>Ctrl+K</kbd>
        </button>
        <button
          type="button"
          className={`topbar-console-btn ${consoleDrawerOpen ? 'is-open' : ''}`}
          onClick={toggleConsoleDrawer}
          aria-pressed={consoleDrawerOpen}
          aria-label="Toggle live daemon console drawer"
          data-tip="Toggle Quake Console Drawer (`)"
        >
          <span>`_`</span>
        </button>
        <button
          type="button"
          className="icon-btn"
          onClick={() => setShortcutHudOpen(true)}
          aria-label="Keyboard shortcuts"
          data-tip="Keyboard shortcuts (?)"
        >
          ?
        </button>
        <a
          className="topbar-link"
          href={fundContributeUrl('topbar')}
          target="_blank"
          rel="noopener noreferrer"
          data-tip="0% mandatory fee — voluntarily fund DCENT_OS development."
        >
          Fund
        </a>
        <span className="topbar-divider" aria-hidden="true" />
        <TopbarClock />
        <button
          className={`icon-btn ${refreshing ? 'spin' : ''}`}
          onClick={triggerRefresh}
          type="button"
          disabled={refreshing}
          aria-busy={refreshing}
          data-tip="Refresh miner status now"
          aria-label="Refresh miner status now"
        >
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M3 10a7 7 0 0112-5l2 2M17 4v4h-4" />
            <path d="M17 10a7 7 0 01-12 5l-2-2M3 16v-4h4" />
          </svg>
        </button>
        <button
          className="icon-btn"
          onClick={props.onOpenConfig}
          type="button"
          data-tip="Miner configuration (Power, Pools, General, ATM, Firmware)."
          aria-label="Open miner configuration"
        >
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="10" cy="10" r="2.5" />
            <path d="M10 2v2.5M10 15.5V18M2 10h2.5M15.5 10H18M4.2 4.2l1.8 1.8M14 14l1.8 1.8M4.2 15.8L6 14M14 6l1.8-1.8" />
          </svg>
        </button>
        <span className="topbar-divider" aria-hidden="true" />
        <DonatingIndicator />
        <FindMyMiner />
        <ModePillSwitch />
      </div>
    </div>
  );
}
