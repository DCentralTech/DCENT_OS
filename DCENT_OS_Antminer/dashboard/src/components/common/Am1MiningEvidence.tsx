import { InfoBanner } from './InfoBanner';

const classic = {
  level: 'S',
  result: 'BM1387 work encoding and pool submission have been replayed in simulation.',
  risk: 'A daemon crash can leave the hashboards powered. Emergency cutoff on this controller still needs verification.',
};
const c43 = {
  level: 'S',
  result: 'BM1393 work and pool submission have been replayed on a modeled C43 controller.',
  risk: 'A daemon crash can leave the hashboards powered. Emergency cutoff on this controller still needs verification.',
};
const apw8 = {
  level: 'S',
  result: 'The native BM1391 coordinator has submitted a share in simulation.',
  risk: 'Physical rail shutdown at the shipped voltage setting still needs verification.',
};
const evidence: Record<string, typeof classic> = {
  'am1-s9': classic,
  'am1-s9i': classic,
  'am1-s9j': classic,
  'am1-s9se': c43,
  'am1-s9k': c43,
  'am1-s15': apw8,
  'am1-t15': apw8,
  'am1-t9plus': {
    level: 'U',
    result: 'Native T9+ mining has no verified carrier.',
    risk: 'The power controller and emergency cutoff must be identified before hashing.',
  },
};

export function Am1MiningEvidence({ board, surface }: {
  board?: string | null;
  surface: 'setup' | 'status';
}) {
  if (!board || !Object.prototype.hasOwnProperty.call(evidence, board)) return null;
  const row = evidence[board];
  return (
    <div data-mining-evidence={surface} data-board={board} data-evidence-class={row.level}>
      <InfoBanner tone="warn" title={`${board} mining evidence · Class ${row.level}`}>
        <span>{row.result}</span>{' '}<span data-mining-risk>{row.risk}</span>
      </InfoBanner>
    </div>
  );
}
