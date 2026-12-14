#!/usr/bin/env node
// Defuse tree scanner: finds injected loaders in a working tree without running anything in it.
// No dependencies on purpose: it must run before `npm install`, and must never load the repo's code.
//
// Usage: node scan-tree.mjs [dir ...] [--json] [--signatures path] [--include-node-modules] [--min high|medium|critical]
// Exit code: 0 = nothing at or above --min (default: high), 1 = findings, 2 = usage error.
//
// It reads files as text only. It never imports, requires or evaluates anything it scans.

import { readdirSync, readFileSync, statSync, existsSync, lstatSync } from 'node:fs';
import { join, relative, dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 && args[i + 1] ? args[i + 1] : d; };
const roots = args.filter((a, i) => !a.startsWith('--') && !['--signatures', '--min'].includes(args[i - 1]));
if (roots.length === 0) roots.push('.');

const sigPath = opt('--signatures', join(dirname(SELF), '..', 'signatures.json'));
const altSig = join(dirname(SELF), 'defuse-signatures.json'); // when copied into a repo as scripts/
const sigFile = existsSync(sigPath) ? sigPath : existsSync(altSig) ? altSig : null;
if (!sigFile) { console.error(`defuse: signatures file not found (${sigPath})`); process.exit(2); }
const SIG = JSON.parse(readFileSync(sigFile, 'utf8'));
const RANK = { medium: 1, high: 2, critical: 3 };
const MIN = RANK[opt('--min', 'high')] ?? 2;

const CONFIG = new RegExp(SIG.configFile);
const PATTERNS = SIG.patterns.map((p) => ({ ...p, re: new RegExp(p.regex) }));
// A signatures file with no malware-family patterns is useless or tampered with (e.g. emptied in a pull request).
if (!PATTERNS.some((p) => p.family)) { console.error(`defuse: ${sigFile} has no malware-family patterns; refusing to report "clean". Use the signatures shipped with Defuse.`); process.exit(2); }
const ALLOW_LONG = (SIG.longLineAllow || []).map((r) => new RegExp(r));
const PKG = SIG.packageScripts;
const PKG_RE = PKG ? new RegExp(PKG.regex) : null;
const BAD_PKGS = new Set((SIG.badPackages || []).map((b) => `${b.name}@${b.version}`));

const CODE_EXT = /\.(c|m)?(j|t)sx?$/;
const SKIP_DIRS = new Set(['.git', '.next', '.turbo', '.expo', '.vercel', '.output', 'coverage', '.cache', 'Pods', 'DerivedData']);
const MAX_BYTES = 4 * 1024 * 1024;
const withNM = flag('--include-node-modules');

const findings = [];
let filesScanned = 0;
const SKIP_SELF = new Set([resolve(SELF), resolve(sigFile)]);

function excerpt(line, idx) {
  // Show where the match is without dumping a whole obfuscated payload into the terminal.
  const ws = line.search(/[ \t]{200,}/);
  if (ws >= 0) {
    const tail = line.slice(ws).replace(/^[ \t]+/, '');
    return `${line.slice(0, Math.min(ws, 60))}⟨${line.length - line.trimEnd().length + (line.slice(ws).length - tail.length)} spaces⟩${tail.slice(0, 60)}…`;
  }
  const start = Math.max(0, idx - 40);
  return (start > 0 ? '…' : '') + line.slice(start, idx + 80) + (idx + 80 < line.length ? '…' : '');
}

function scanFile(abs, rel) {
  if (SKIP_SELF.has(resolve(abs))) return;
  let st;
  try { st = statSync(abs); } catch { return; }
  if (st.size > MAX_BYTES) return;
  let text;
  try { text = readFileSync(abs, 'utf8'); } catch { return; }
  filesScanned++;
  const posix = rel.split(sep).join('/');
  const isConfig = CONFIG.test(posix);
  const isCode = CODE_EXT.test(posix);
  const longOk = ALLOW_LONG.some((r) => r.test(posix));

  if (posix.endsWith('package.json') && PKG_RE) {
    try {
      const pj = JSON.parse(text);
      for (const h of PKG.hooks) {
        const s = pj.scripts?.[h];
        if (s && PKG_RE.test(s)) findings.push({ file: posix, line: 0, id: 'PKG-INSTALL-SCRIPT', severity: PKG.severity, why: `${h}: ${PKG.why}`, excerpt: s.slice(0, 160) });
      }
    } catch { /* not JSON we can read */ }
  }
  if (BAD_PKGS.size && /(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock)$/.test(posix)) {
    for (const key of BAD_PKGS) {
      const [name, version] = [key.slice(0, key.lastIndexOf('@')), key.slice(key.lastIndexOf('@') + 1)];
      if (text.includes(name) && text.includes(version)) findings.push({ file: posix, line: 0, id: 'PKG-KNOWN-BAD', severity: 'critical', why: `Lockfile references known-bad ${key}`, excerpt: key });
    }
  }
  if (!isCode) return;

  const lines = text.split('\n');
  for (let n = 0; n < lines.length; n++) {
    const line = lines[n];
    for (const p of PATTERNS) {
      if (p.scope === 'config' && !isConfig) continue;
      if (p.id === 'GEN-WS-TAIL' && longOk) continue;
      const m = p.re.exec(line);
      if (!m) continue;
      findings.push({ file: posix, line: n + 1, id: p.id, family: p.family, severity: p.severity, why: p.why, excerpt: excerpt(line, m.index) });
    }
  }
}

function walk(dir, root) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const abs = join(dir, e.name);
    if (e.isSymbolicLink()) continue; // never follow links out of the tree
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      if (e.name === 'node_modules' && !withNM) continue;
      walk(abs, root);
    } else if (e.isFile()) {
      scanFile(abs, relative(root, abs));
    }
  }
}

for (const r of roots) {
  const root = resolve(r);
  if (!existsSync(root)) { console.error(`defuse: no such path: ${r}`); process.exit(2); }
  if (lstatSync(root).isFile()) scanFile(root, relative(dirname(root), root));
  else walk(root, root);
}

const shown = findings.filter((f) => RANK[f.severity] >= MIN);
if (flag('--json')) {
  console.log(JSON.stringify({ signaturesVersion: SIG.version, filesScanned, findings: shown }, null, 2));
} else {
  console.log(`defuse scan · signatures ${SIG.version} · ${filesScanned} files scanned`);
  if (shown.length === 0) {
    console.log('No findings at or above the chosen severity. (Not found ≠ proven clean: see the report.)');
  } else {
    const order = (a, b) => RANK[b.severity] - RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line;
    for (const f of shown.sort(order)) {
      console.log(`\n[${f.severity.toUpperCase()}] ${f.id}  ${f.file}${f.line ? ':' + f.line : ''}`);
      console.log(`  ${f.why}`);
      console.log(`  ${f.excerpt}`);
    }
    console.log(`\n${shown.length} finding(s). Do NOT install, build, run dev or test in this tree until they are resolved.`);
  }
}
process.exit(shown.length ? 1 : 0);
