// Global + Advanced keyboard shortcuts:
// - Global vim navigation chords: g d (Dashboard), g t (Tuning), g a (Autotuner),
//   g p (Pools), g f (Temp & Fans), g o (Firmware/OTA), g l (Logs), g s (Settings)
// - Global ` (backtick): toggles Quake-style slide-up Live Console Drawer in any mode
// - Global ? : toggles monospace Keyboard Shortcut HUD modal
// - Global Ctrl+K / Cmd+K : opens Command Palette
// - Alt+1..9 : direct Advanced instrument jump

import { useEffect, useCallback, useRef, useState } from 'react';
import { useMinerStore } from '../store/miner';

export const ADVANCED_SHORTCUT_KEYS: Record<string, string> = {
  console: 'Alt+1',
  chipmap: 'Alt+2',
  templates: 'Alt+3',
  fpga: 'Alt+4',
  i2c: 'Alt+5',
  asic: 'Alt+6',
  voltage: 'Alt+7',
  api: 'Alt+8',
  diagnostics: 'Alt+9',
};

const ADVANCED_SHORTCUT_ROUTES = [
  { page: 'console', description: 'Console' },
  { page: 'chipmap', description: 'Chip Map' },
  { page: 'templates', description: 'Own Templates' },
  { page: 'fpga', description: 'FPGA Registers' },
  { page: 'i2c', description: 'I2C Bus' },
  { page: 'asic', description: 'ASIC Commander' },
  { page: 'voltage', description: 'Voltage And PID' },
  { page: 'api', description: 'API Explorer' },
  { page: 'diagnostics', description: 'Diagnostics' },
] as const;

export const VIM_CHORD_ROUTES: Record<string, { page: string; description: string }> = {
  d: { page: 'dashboard', description: 'Go to Dashboard' },
  t: { page: 'tuning', description: 'Go to Mining & Profiles' },
  a: { page: 'autotuner', description: 'Go to Autotuner' },
  p: { page: 'pools', description: 'Go to Pools & Shares' },
  f: { page: 'temperature', description: 'Go to Temp & Fans' },
  o: { page: 'system/firmware', description: 'Go to Firmware & A/B Slots' },
  l: { page: 'logs', description: 'Go to Logs' },
  s: { page: 'settings', description: 'Go to Settings' },
};

export interface ShortcutEntry {
  keys: string;
  description: string;
}

export const SHORTCUT_REFERENCE: ShortcutEntry[] = [
  { keys: 'Ctrl+K', description: 'Command palette' },
  { keys: '`', description: 'Toggle Quake console drawer' },
  { keys: '?', description: 'Toggle shortcut reference HUD' },
  { keys: 'Escape', description: 'Close modal / console drawer' },
  ...Object.entries(VIM_CHORD_ROUTES).map(([k, r]) => ({
    keys: `g ${k}`,
    description: r.description,
  })),
  ...ADVANCED_SHORTCUT_ROUTES.map(route => ({
    keys: ADVANCED_SHORTCUT_KEYS[route.page],
    description: route.description,
  })),
];

interface UseKeyboardShortcutsOptions {
  setCurrentPage: (page: string) => void;
  onConsoleFocus?: () => void;
  onEscape?: () => void;
  onCommandPalette?: () => void;
  globalMode?: boolean;
}

export function useKeyboardShortcuts({
  setCurrentPage,
  onConsoleFocus,
  onEscape,
  onCommandPalette,
  globalMode = false,
}: UseKeyboardShortcutsOptions) {
  const [showHelp, setShowHelp] = useState(false);
  const pendingGRef = useRef<number | null>(null);

  const handleKeyDown = useCallback((e: KeyboardEvent) => {
    const target = e.target as HTMLElement | null;
    const tag = target?.tagName;
    const isInput = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(target?.isContentEditable);

    // Ctrl+K or Cmd+K: command palette (handled by mode-local owner when passed)
    if (!globalMode && (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if (onCommandPalette) {
        e.preventDefault();
        onCommandPalette();
      }
      return;
    }

    // Alt+1..9: direct Advanced instrument jump (Advanced mode only — never hijack Standard/Heater)
    if (!globalMode && e.altKey && !e.shiftKey && !e.ctrlKey && !e.metaKey) {
      const num = parseInt(e.key, 10);
      if (num >= 1 && num <= 9) {
        e.preventDefault();
        const route = ADVANCED_SHORTCUT_ROUTES[num - 1];
        setCurrentPage(route.page);
        if (route.page === 'console') {
          onConsoleFocus?.();
        }
        return;
      }
    }

    // Escape: close modals, shortcut HUD, and Quake console drawer
    if (e.key === 'Escape') {
      setShowHelp(false);
      if (globalMode) {
        useMinerStore.getState().setShortcutHudOpen(false);
        useMinerStore.getState().setConsoleDrawerOpen(false);
      }
      onEscape?.();
      return;
    }

    // Only the global AppShell listener handles `, ?, and vim g+<key> chords
    // so Hacker mode never fires two listeners for the same keypress.
    if (!globalMode || isInput || e.ctrlKey || e.metaKey || e.altKey) return;

    // ? key: toggle global shortcut HUD
    if (e.key === '?') {
      e.preventDefault();
      const st = useMinerStore.getState();
      st.setShortcutHudOpen(!st.shortcutHudOpen);
      return;
    }

    // Backtick: toggle global Quake console drawer
    if (e.key === '`') {
      e.preventDefault();
      useMinerStore.getState().toggleConsoleDrawer();
      return;
    }

    // Vim-style g+<key> navigation chords
    const lower = e.key.toLowerCase();
    if (pendingGRef.current !== null) {
      window.clearTimeout(pendingGRef.current);
      pendingGRef.current = null;
      const chord = VIM_CHORD_ROUTES[lower];
      if (chord) {
        e.preventDefault();
        setCurrentPage(chord.page);
        return;
      }
    }
    if (lower === 'g') {
      pendingGRef.current = window.setTimeout(() => {
        pendingGRef.current = null;
      }, 900);
    }
  }, [setCurrentPage, onConsoleFocus, onEscape, onCommandPalette, globalMode]);

  useEffect(() => {
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      if (pendingGRef.current !== null) window.clearTimeout(pendingGRef.current);
    };
  }, [handleKeyDown]);

  return { showHelp, setShowHelp };
}
