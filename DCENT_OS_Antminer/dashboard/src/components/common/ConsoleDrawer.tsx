import React, { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../../api/client';
import { useMinerStore } from '../../store/miner';
import { formatHashrateShort } from '../../utils/format';
import { getLiveWallWatts } from '../../utils/power';

type LevelFilter = 'all' | 'info' | 'warn' | 'error';

interface ConsoleReply {
  id: number;
  text: string;
}

export function ConsoleDrawer() {
  const open = useMinerStore(s => s.consoleDrawerOpen);
  const setOpen = useMinerStore(s => s.setConsoleDrawerOpen);
  const logEntries = useMinerStore(s => s.logEntries);
  const status = useMinerStore(s => s.status);
  const transport = useMinerStore(s => s.transport);
  const setCurrentPage = useMinerStore(s => s.setCurrentPage);
  const setMode = useMinerStore(s => s.setMode);
  const addToast = useMinerStore(s => s.addToast);

  const [filter, setFilter] = useState<LevelFilter>('all');
  const [cmd, setCmd] = useState('');
  const [replies, setReplies] = useState<ConsoleReply[]>([]);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      window.setTimeout(() => inputRef.current?.focus(), 40);
    }
  }, [open]);

  useEffect(() => {
    if (open && bodyRef.current) {
      bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
    }
  }, [open, logEntries.length, replies.length]);

  const filteredLogs = useMemo(() => {
    const tail = logEntries.slice(-120);
    if (filter === 'all') return tail;
    return tail.filter(entry => entry.level === filter);
  }, [logEntries, filter]);

  if (!open) return null;

  const hr = formatHashrateShort(status?.hashrate_ghs ?? 0);
  const watts = getLiveWallWatts(status?.power);
  const ths = (status?.hashrate_ghs ?? 0) / 1000;
  const jth = watts > 0 && ths > 0 ? `${(watts / ths).toFixed(1)} J/TH` : '—';

  const appendReply = (text: string) => {
    setReplies(prev => [...prev.slice(-40), { id: Date.now() + Math.random(), text }]);
  };

  const runCommand = async (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    appendReply(`> ${trimmed}`);
    const [head, ...rest] = trimmed.split(/\s+/);
    const verb = head.toLowerCase();
    const arg = rest.join(' ').toLowerCase();

    if (verb === 'help') {
      appendReply('Commands: status | chains | pools | ota | locate | goto <page> | mode <heater|standard|hacker> | clear | close');
      return;
    }
    if (verb === 'clear') {
      setReplies([]);
      return;
    }
    if (verb === 'close' || verb === 'exit') {
      setOpen(false);
      return;
    }
    if (verb === 'status') {
      appendReply(`HR=${hr.value} ${hr.unit} | W=${watts > 0 ? Math.round(watts) : '—'} | EFF=${jth} | POOL=${status?.pool?.status ?? 'unknown'} | TX=${transport}`);
      return;
    }
    if (verb === 'chains') {
      const chains = status?.chains ?? [];
      if (chains.length === 0) {
        appendReply('No hashboards reported.');
      } else {
        chains.forEach(c => {
          const cf = formatHashrateShort(c.hashrate_ghs);
          appendReply(`chain#${c.id}: ${cf.value} ${cf.unit} | ${c.frequency_mhz}MHz | ${(c.voltage_mv / 1000).toFixed(2)}V | ${c.temp_c.toFixed(1)}C | chips=${c.chips}`);
        });
      }
      return;
    }
    if (verb === 'pools') {
      appendReply(`url=${status?.pool?.url || 'none'} status=${status?.pool?.status || 'idle'} diff=${status?.pool?.difficulty ?? 'n/a'} donating=${Boolean(status?.pool?.donating)}`);
      return;
    }
    if (verb === 'ota' || verb === 'slots') {
      setCurrentPage('system/firmware');
      appendReply('Navigated to Firmware & A/B Slots (#/system/firmware).');
      return;
    }
    if (verb === 'locate') {
      try {
        await api.triggerLocate();
        appendReply('Locate LED beacon triggered.');
      } catch {
        appendReply('Locate LED command rejected.');
      }
      return;
    }
    if (verb === 'goto' && arg) {
      setCurrentPage(arg);
      appendReply(`Navigated to #/${arg}`);
      return;
    }
    if (verb === 'mode' && (arg === 'heater' || arg === 'standard' || arg === 'hacker')) {
      setMode(arg);
      appendReply(`Switched UI mode to ${arg}.`);
      return;
    }
    appendReply(`Unknown command '${head}'. Type 'help' for available commands.`);
  };

  const copyTail = async () => {
    const text = filteredLogs
      .map(l => `[${new Date(l.timestamp).toISOString()}] [${l.level.toUpperCase()}] ${l.message}`)
      .join('\n');
    try {
      await navigator.clipboard.writeText(text);
      addToast('Copied console tail to clipboard', 'info');
    } catch {
      addToast('Clipboard unavailable in this browser context', 'warning');
    }
  };

  return (
    <section
      className="quake-console-drawer"
      role="region"
      aria-label="Global live daemon console drawer"
      data-testid="global-console-drawer"
    >
      <div className="quake-console-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <strong>DCENT_OS LIVE CONSOLE</strong>
          <span style={{ color: 'var(--accent)' }}>{hr.value} {hr.unit} · {watts > 0 ? `${Math.round(watts)}W` : '— W'} · {jth}</span>
          <span style={{ opacity: 0.7 }}>[{transport}]</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {(['all', 'info', 'warn', 'error'] as LevelFilter[]).map(lvl => (
            <button
              key={lvl}
              type="button"
              onClick={() => setFilter(lvl)}
              style={{
                background: filter === lvl ? 'rgba(0,255,65,.18)' : 'transparent',
                border: '1px solid rgba(0,255,65,.3)',
                color: 'var(--term-green)',
                font: '700 .64rem/1 var(--font-mono)',
                padding: '3px 7px',
                textTransform: 'uppercase',
                cursor: 'pointer',
              }}
            >
              {lvl}
            </button>
          ))}
          <button
            type="button"
            onClick={() => { void copyTail(); }}
            style={{ background: 'transparent', border: '1px solid rgba(255,255,255,.2)', color: 'var(--fg-secondary)', font: '700 .64rem/1 var(--font-mono)', padding: '3px 7px', cursor: 'pointer' }}
          >
            COPY
          </button>
          <button
            type="button"
            onClick={() => setOpen(false)}
            aria-label="Close live console drawer"
            style={{ background: 'transparent', border: '1px solid rgba(255,255,255,.2)', color: 'var(--fg-primary)', font: '700 .68rem/1 var(--font-mono)', padding: '3px 8px', cursor: 'pointer' }}
          >
            ESC / `
          </button>
        </div>
      </div>

      <div ref={bodyRef} className="quake-console-body">
        {filteredLogs.length === 0 && replies.length === 0 && (
          <div style={{ opacity: 0.65 }}>
            Waiting for WebSocket daemon log frames… Type <strong>help</strong> below for quick operator commands.
          </div>
        )}
        {filteredLogs.map(entry => (
          <div key={entry.id} style={{ color: entry.level === 'error' ? 'var(--red)' : entry.level === 'warn' ? 'var(--yellow)' : 'var(--term-green)' }}>
            <span style={{ opacity: 0.55 }}>[{new Date(entry.timestamp).toLocaleTimeString()}]</span> [{entry.level.toUpperCase()}] {entry.message}
          </div>
        ))}
        {replies.map(r => (
          <div key={r.id} style={{ color: '#FFC94D' }}>{r.text}</div>
        ))}
      </div>

      <form
        className="quake-console-form"
        onSubmit={e => {
          e.preventDefault();
          const next = cmd;
          setCmd('');
          void runCommand(next);
        }}
      >
        <span style={{ color: 'var(--accent)', fontWeight: 800 }}>dcent&gt;</span>
        <input
          ref={inputRef}
          type="text"
          value={cmd}
          onChange={e => setCmd(e.target.value)}
          placeholder="status | chains | pools | ota | locate | goto tuning | mode hacker | help"
          aria-label="Console command input"
          className="quake-console-input"
        />
      </form>
    </section>
  );
}
