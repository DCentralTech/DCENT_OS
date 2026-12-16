import type { DiagnosticsResponse } from '../../api/types';

const boards = new Set([
  'am2-s21-hydro', 'am2-s21e-hydro', 'am2-s21e-xp-hydro', 'am2-s21plus-hydro',
  'am2-s21plus-hydro-hv', 'am2-s21xp-hydro', 'am2-s21xp-hydro-hv', 'am2-s23e-u2h',
  'am2-u3s21exph', 'am3-t21', 'amlogic-s21ehydro', 'amlogic-s21imm', 'amlogic-s21plus',
  'amlogic-s21plusplus', 'amlogic-s21proplus', 'amlogic-s21xpimm', 'amlogic-s23',
  'amlogic-u3s23h', 'cv1835-s21plus-hydro', 'cv1835-t21', 't21-xil',
]);

type Build = Pick<DiagnosticsResponse, 'board_target' | 'channel' | 'signature_state'>;

export function MiningTrialNotice({ build, boardHint }: { build?: Build | null; boardHint?: string | null }) {
  const board = build?.board_target ?? boardHint;
  if (!board || !boards.has(board)) return null;
  const channel = build?.signature_state === 'verified' ? build.channel : null;
  if (channel === 'stable' || channel === 'beta') return null;
  return <aside className="section" aria-label="Mining trial evidence">
    <strong>{board} · {channel || 'Release channel unverified'}</strong>
    <p>Offline work and shutdown tests cannot confirm this unit’s power cutoff, cooling or pool-side shares.
      Check the release receipt for your image and hashboard selector before starting a pool.</p>
    <p>To report a problem, attach a redacted <code>dcent support bundle</code> to a{' '}
      <a href="https://github.com/DCentralTech/DCENT_OS/issues" target="_blank" rel="noreferrer">DCENT_OS issue</a>.</p>
  </aside>;
}
