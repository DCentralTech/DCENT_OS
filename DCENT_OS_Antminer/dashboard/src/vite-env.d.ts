/// <reference types="vite/client" />

// J5 (wave 8, conditional skins): virtual side-effect modules resolved by
// the dcentModeStyles() plugin in vite.config.ts. They import the
// mode-exclusive stylesheets (base layers + handoff skins) that
// DCENT_DASHBOARD_MODE_SET selects at BUILD time; see that plugin for the
// mode-set grammar. Declared here so `tsc` (npm run build gate) accepts the
// imports in main.tsx.
declare module 'virtual:dcent-mode-styles/base';
declare module 'virtual:dcent-mode-styles/skins';
declare module '../../../../../dcent-ui-shared/mining-status.js';

declare const DcentMiningStatus: {
  describe(family: string, snapshot: unknown, context?: Record<string, unknown>): Record<string, unknown>;
  summary(view: Record<string, unknown>): string;
  render(element: HTMLElement, family: string, snapshot: unknown, context?: Record<string, unknown>): Record<string, unknown>;
  normalizeMode(value: unknown): string | null;
};
