import { defineConfig } from 'vite';
import type { PluginOption, PreviewServer, ViteDevServer } from 'vite';
import react from '@vitejs/plugin-react';
import { viteSingleFile } from 'vite-plugin-singlefile';
import path from 'path';
import { deduplicateDashboardCss } from './scripts/deduplicate-css';

const dashboardProxyTarget = process.env.DCENT_DASHBOARD_PROXY_TARGET ?? 'http://127.0.0.1:8080';
const dashboardWsProxyTarget =
  process.env.DCENT_DASHBOARD_WS_PROXY_TARGET ?? dashboardProxyTarget.replace(/^http/, 'ws');

function installDiagnosticBannerStub(server: ViteDevServer | PreviewServer) {
  server.middlewares.use('/static/diagnostic-banner.js', (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
      res.statusCode = 204;
      res.end();
      return;
    }
    next();
  });
}

function diagnosticBannerDevPlugin(): PluginOption {
  return {
    name: 'dcentos-diagnostic-banner-dev',
    configureServer(server: ViteDevServer) {
      installDiagnosticBannerStub(server);
    },
    configurePreviewServer(server: PreviewServer) {
      installDiagnosticBannerStub(server);
    },
  };
}

// ── J5 (wave 8, ADJ-12 conditional skins) ────────────────────────────────────
// BUILD-TIME mode-set selection for the dashboard's mode-exclusive CSS.
//
//   DCENT_DASHBOARD_MODE_SET=all            (default) ship every mode's CSS
//   DCENT_DASHBOARD_MODE_SET=standard       standard only
//   DCENT_DASHBOARD_MODE_SET=standard,heater  …any comma/space list
//
// Why build-time: viteSingleFile() inlines dynamic imports, so a runtime
// fetch of a skin costs the same bytes in the one-file bundle (size-guard
// header law). Selection therefore happens HERE: main.tsx imports the two
// virtual modules below and this plugin resolves them to STATIC import
// lists filtered by the mode set, preserving the pre-wave-8 cascade order
// exactly (base AND skins; verified in wave8/j5-skins-speed.md). Pruned
// files never enter the module graph, so they cost zero bytes.
//
// 'standard' is ALWAYS included (warned if requested without it): the store
// boots in standard mode and StandardDashboard is eagerly rendered, so a
// build without standard.css would flash unstyled on first paint.
//
// Scope of pruning — mode-EXCLUSIVE files only (verified: every selector in
// them is scoped to their .mode-* root, except handoff-skin-hacker's single
// body:has(.mode-hacker) rule, which can only match while the hacker tree is
// mounted; and the three cross-mode families .circuit-warning / .adv-msg /
// .dp-table were relocated to the always-shipped mode-shared.css):
//   heater : basic.css, handoff-skin-heater.css      (.mode-basic)
//   hacker : advanced.css, handoff-skin-hacker.css   (.mode-hacker)
//   standard: standard.css, handoff-skin-standard.css, handoff-skin-tuning.css
// Caveat (documented in wave8/j5-skins-speed.md): the runtime mode switcher
// still offers heater/hacker in ANY build; switching into a pruned mode
// renders that mode's data without its skin. Per-mode-set builds are
// operator-adjudicated SKUs, not the default.
const MODE_BASE_CSS: Record<'heater' | 'standard' | 'hacker', string[]> = {
  heater: [],
  standard: [],
  hacker: [],
};
const MODE_SKIN_CSS: Record<'heater' | 'standard' | 'hacker', string[]> = {
  heater: ['/src/styles/heater.css'],
  standard: ['/src/styles/standard.css'],
  hacker: ['/src/styles/hacker.css'],
};

function resolveModeSet(raw: string | undefined): Set<'heater' | 'standard' | 'hacker'> {
  const requested = (raw ?? 'all')
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((token) => token.toLowerCase());
  const modes: Array<'heater' | 'standard' | 'hacker'> = [];
  for (const token of requested) {
    if (token === 'all') {
      modes.push('heater', 'standard', 'hacker');
    } else if (token === 'heater' || token === 'standard' || token === 'hacker') {
      modes.push(token);
    } else {
      throw new Error(
        `[dcent-mode-styles] unknown DCENT_DASHBOARD_MODE_SET token '${token}' ` +
          `(expected: all | standard | heater | hacker, comma/space separated). ` +
          `Refusing to build with a silent typo: a pruned mode would ship unstyled.`,
      );
    }
  }
  const set = new Set(modes.length ? modes : ['heater', 'standard', 'hacker']);
  if (!set.has('standard')) {
    console.warn(
      '[dcent-mode-styles] standard forced ON: the app boots in standard mode ' +
        '(StandardDashboard renders eagerly), so standard.css must always ship.',
    );
    set.add('standard');
  }
  return set;
}

function dcentModeStylesPlugin(): PluginOption {
  const modeSet = resolveModeSet(process.env.DCENT_DASHBOARD_MODE_SET);
  const summary = [...modeSet].sort().join(',');
  const emit = (which: 'base' | 'skins') => {
    const key = which === 'base' ? MODE_BASE_CSS : MODE_SKIN_CSS;
    // canonical import order = main.tsx's pre-wave-8 order: basic,
    // standard, advanced / skin-standard, skin-tuning, skin-heater, skin-hacker
    const order: Array<'heater' | 'standard' | 'hacker'> =
      which === 'base' ? ['heater', 'standard', 'hacker'] : ['standard', 'heater', 'hacker'];
    const imports = order
      .flatMap((mode) => (modeSet.has(mode) ? key[mode] : []))
      .map((file) => `import '${file}';`)
      .join('\n');
    return `${imports}\n`;
  };
  console.log(`[dcent-mode-styles] mode set: ${summary} (CSS: ${summary === 'heater,hacker,standard' ? 'all modes' : summary})`);
  return {
    name: 'dcent-mode-styles',
    enforce: 'pre',
    resolveId(id) {
      if (id === 'virtual:dcent-mode-styles/base' || id === 'virtual:dcent-mode-styles/skins') {
        return `\0${id}`;
      }
      return null;
    },
    load(id) {
      if (id === '\0virtual:dcent-mode-styles/base') return emit('base');
      if (id === '\0virtual:dcent-mode-styles/skins') return emit('skins');
      return null;
    },
  };
}

export default defineConfig({
  // The CSS asset is pruned after Vite minifies it and before it is inlined.
  plugins: [diagnosticBannerDevPlugin(), dcentModeStylesPlugin(), react(), deduplicateDashboardCss(), viteSingleFile()],
  esbuild: {
    pure: ['console.debug', 'console.info', 'console.warn', 'console.error'],
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  build: {
    target: 'es2022',
    modulePreload: false,
    minify: 'esbuild',
    cssMinify: true,
    assetsInlineLimit: 100000000,
    rollupOptions: {
      output: {
        manualChunks: undefined,
      },
    },
  },
  server: {
    proxy: {
      '/api': dashboardProxyTarget,
      '/ws': {
        target: dashboardWsProxyTarget,
        ws: true,
      },
    },
  },
});
