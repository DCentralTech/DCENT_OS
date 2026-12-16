import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { gunzipSync, inflateRawSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const distDir = path.join(root, 'dist');
const indexPath = path.join(distDir, 'index.html');
const gzipPath = `${indexPath}.gz`;
const shaPath = `${indexPath}.sha256`;
const bannerTag = '<script src="/static/diagnostic-banner.js" defer></script>';
const legacyBannerTag = '<script src="/static/diagnostic-banner.js"></script>';

function formatBytes(bytes) {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / 1024 / 1024).toFixed(2)} MiB`;
  }
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

if (!fs.existsSync(indexPath)) {
  console.error('[precompress] dist/index.html is missing. Run vite build first.');
  process.exit(1);
}

let html = fs.readFileSync(indexPath, 'utf8');
if (html.includes(legacyBannerTag)) {
  html = html.replaceAll(legacyBannerTag, bannerTag);
}
if (!html.includes(bannerTag)) {
  if (html.includes('</body>')) {
    html = html.replace('</body>', `${bannerTag}</body>`);
  } else {
    html += bannerTag;
  }
}

const finalHtml = Buffer.from(html);
fs.writeFileSync(indexPath, finalHtml);

const sha256 = createHash('sha256').update(finalHtml).digest('hex');
// Release compression runs only on the build host. The miner/browser still
// receives the same HTML in one ordinary gzip member, with no new target tool.
// A private environment also prevents GZIP/PIGZ/TZ options from changing output
// across repro-a and repro-b builds (fixed 4-worker Zopfli: pigz -11 -p 4 -n -c).
const compressionEnv = {
  PATH: process.env.PATH ?? '/usr/bin:/bin',
  LANG: 'C',
  LC_ALL: 'C',
  TZ: 'UTC',
  OMP_NUM_THREADS: '1',
};
if (process.env.HOME) compressionEnv.HOME = process.env.HOME;
// Use a file for stdin so the compressor sees EOF without relying on the
// synchronous child-process input pipe for the entire dashboard.
const inputFd = fs.openSync(indexPath, 'r');
let compressed;
try {
  compressed = spawnSync('pigz', ['-11', '-p', '4', '-n', '-c'], {
    stdio: [inputFd, 'pipe', 'pipe'],
    env: compressionEnv,
    timeout: 600_000,
    killSignal: 'SIGKILL',
    maxBuffer: 8 * 1024 * 1024,
  });
} finally {
  fs.closeSync(inputFd);
}
if (compressed.error || compressed.signal || compressed.status !== 0) {
  const reason = compressed.error?.code === 'ENOENT'
    ? 'Production compression requires Zopfli-enabled pigz (tested with 2.8). Install it on Linux with: sudo apt-get install pigz'
    : `pigz -11 failed (${compressed.error?.code ?? compressed.signal ?? compressed.status}): ${compressed.stderr?.toString().trim() ?? ''}`;
  console.error(`[precompress] ${reason}`);
  process.exit(1);
}
const gzip = compressed.stdout;
// -n with stdin must omit names/timestamps. Raw deflate consumption proves
// there is exactly one member; gunzip additionally verifies its CRC/footer.
if (gzip.length < 18 || gzip.subarray(0, 8).toString('hex') !== '1f8b080000000000') {
  throw new Error('pigz did not produce the expected deterministic gzip header');
}
const member = inflateRawSync(gzip.subarray(10), {
  info: true,
  maxOutputLength: finalHtml.length,
});
if (10 + member.engine.bytesWritten + 8 !== gzip.length ||
    gzip.readUInt32LE(gzip.length - 4) !== finalHtml.length ||
    !member.buffer.equals(finalHtml) ||
    !gunzipSync(gzip, { maxOutputLength: finalHtml.length }).equals(finalHtml) ||
    createHash('sha256').update(finalHtml).digest('hex') !== sha256) {
  throw new Error('pigz output is not one valid byte-identical gzip member');
}

fs.writeFileSync(gzipPath, gzip);
fs.writeFileSync(shaPath, `${sha256}\n`);

console.log(
  `[precompress] index.html ${formatBytes(finalHtml.byteLength)} raw, ` +
    `${formatBytes(gzip.byteLength)} gzip, sha256 ${sha256.slice(0, 16)}`,
);
