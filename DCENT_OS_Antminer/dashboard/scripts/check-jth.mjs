// Offline RG-23 check. Paths in the allowlist are relative to the source root.
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';

const { values } = parseArgs({ options: {
  root: { type: 'string', default: 'src' },
  allowlist: { type: 'string', default: 'scripts/jth_lint_allowlist.txt' },
} });
const root = resolve(values.root);
const number = String.raw`(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|\.\d+`;
const amount = `(?:${number})`;
const pattern = String.raw`(?:[<>≤≥~≈]=?\s*)?${amount}(?:\s*(?:[-–—]|to)\s*${amount})?\s*J\s*\/\s*TH\b`;
const literal = new RegExp(pattern, 'gi');
const allowances = new Map();
for (const line of readFileSync(values.allowlist, 'utf8').split(/\r?\n/)) {
  if (!line.trim() || line.startsWith('#')) continue;
  const [file, text, count, reason, extra] = line.split('\t');
  if (!file || file !== relative(root, resolve(root, file)) || file.startsWith('..')
      || /[*?\[\]]/.test(file) || !new RegExp(`^${pattern}$`, 'i').test(text)
      || !/^[1-9]\d*$/.test(count) || !reason?.trim() || extra !== undefined) {
    throw new Error(`Invalid literal allowance: ${line}`);
  }
  const key = `${file}\t${text}`;
  if (allowances.has(key)) throw new Error(`Duplicate allowance: ${key}`);
  allowances.set(key, Number(count));
}

function* files(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* files(path);
    else if (entry.isFile()) yield path;
    else throw new Error(`Unexpected source entry: ${path}`);
  }
}

let scanned = 0;
const errors = [];
for (const path of files(root)) {
  const file = relative(root, path);
  const source = readFileSync(path, 'utf8');
  scanned++;
  for (const match of source.matchAll(literal)) {
    const key = `${file}\t${match[0]}`;
    const remaining = allowances.get(key) ?? 0;
    if (remaining > 0) allowances.set(key, remaining - 1);
    else errors.push(`${file}:${source.slice(0, match.index).split('\n').length}: unapproved ${match[0]}`);
  }
}
if (!scanned) throw new Error(`Empty source root: ${root}`);
for (const [key, remaining] of allowances) {
  if (remaining) errors.push(`Stale allowance: ${key} (${remaining} unused)`);
}
if (errors.length) {
  console.error(errors.join('\n'));
  process.exitCode = 1;
} else {
  console.log(`jth_literals: ${scanned} files scanned — PASS`);
}
