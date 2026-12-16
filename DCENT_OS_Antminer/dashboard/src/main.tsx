import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import { I18nProvider } from './i18n/i18n';
import './styles/fonts.css';
import './styles/tokens.css';
import './styles/global.css';
// Cross-mode rule families (circuit-warning, adv-msg, dp-table) that live
// in mode-exclusive files by history but render outside their mode tree.
// Always shipped; see mode-shared.css for the relocation evidence.
import './styles/mode-shared.css';
// J5 (wave 8): the three mode-EXCLUSIVE base layers now enter the graph via
// a build-time virtual module (vite.config.ts dcentModeStylesPlugin) so
// DCENT_DASHBOARD_MODE_SET can prune non-shipped modes' CSS to zero bytes.
// Default (unset = 'all') imports exactly basic.css + standard.css +
// advanced.css in this position — identical cascade to the pre-wave-8
// static imports. Pruned files never enter the module graph.
import 'virtual:dcent-mode-styles/base';
import './styles/features.css';
import './styles/primitives.css';
import './styles/current-block.css';
import './styles/common.css';
import './styles/charts.css';
import './styles/motion.css';
import 'virtual:dcent-mode-styles/skins';
import './styles/responsive.css';
// Light appearance overrides (UINAV-7) — loaded AFTER the consolidated skins so the
// `[data-appearance=light]` light palette is source-order-late as well as
// specificity-winning (belt-and-suspenders). Only matches when <html> carries
// data-appearance="light"; absent/dark = byte-identical to the prior build.
import './styles/light-theme.css';
// Accent theme engine — applies the stored accent before first paint
// (module side-effect runs synchronously, ahead of createRoot().render).
import './theme/accent';
// Appearance (light/dark) pre-paint applier — stamps data-appearance on <html>
// from the persisted preference before the first paint (no FOUC). Mirrors the
// accent engine's module side-effect; imported right after it.
import './theme/appearance';
// Theme Studio chrome (ZONE C) — palette-pack gallery + live preview
// + custom builder. Loads after the accent engine; reuses common.css's
// .accent-picker grammar and the design tokens.
import './styles/theme-studio.css';
import './styles/fx.css';
// QA mock-telemetry harness — DEV-ONLY, tree-shaken out of production builds
// (import.meta.env.DEV is a compile-time false in prod, so the whole branch +
// the ./dev/* fixtures are dropped — zero bytes ship in the firmware bundle).
// To use: `npm run dev`, then add ?mock to the URL (or set localStorage
// dcent_qa_mock=1). It wraps fetch so every page renders with mock telemetry.
const boot = () =>
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <I18nProvider>
        <App />
      </I18nProvider>
    </React.StrictMode>,
  );

if (import.meta.env.DEV) {
  // Install the QA mock BEFORE the app mounts (so the first poll is mocked),
  // then boot. The whole branch is dropped from production builds.
  import('./dev/mockApi')
    .then(({ isMockEnabled, installMockApi }) => { if (isMockEnabled()) installMockApi(); })
    .catch(() => { /* harness optional */ })
    .finally(boot);
} else {
  boot();
}
