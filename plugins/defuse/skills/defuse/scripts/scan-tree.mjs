#!/usr/bin/env node
// Defuse tree scanner: finds injected loaders in a working tree without running anything in it.
// No dependencies on purpose: it must run before `npm install`, and must never load the repo's code.
//
// Usage: node scan-tree.mjs [dir ...] [--json] [--sarif out.sarif] [--git-history] [--signatures path]
//                            [--include-node-modules] [--min high|medium|critical] [--strict]
//                            [--exclude DIR]... [--repos-out FILE]
// --exclude:     skip this folder (repeatable), e.g. scanning a whole home: ~ --exclude ~/Library --exclude ~/.Trash
// --scan-samples: also report Defuse's own inert test samples (skipped by default by exact SHA-256)
// --repos-out:   write the path of every git clone found during the walk, one per line (for a --git-history pass)
// --git-history: each dir is a git repo; scan every file version reachable from any branch, tag, stash or reflog
//                entry (read from the object database, nothing is checked out).
// Exit code: 0 = nothing at or above --min (default: high), 1 = findings (or, with --strict, files it could not fully read),
// 2 = usage error.
//
// It reads files as text only. It never imports, requires or evaluates anything it scans.

import { readdirSync, readFileSync, writeFileSync, statSync, existsSync, lstatSync, openSync, readSync, closeSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join, relative, dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 && args[i + 1] ? args[i + 1] : d; };
const VALUE_FLAGS = ['--signatures', '--min', '--sarif', '--exclude', '--repos-out'];
const optAll = (n) => args.flatMap((a, i) => (a === n && args[i + 1] ? [args[i + 1]] : []));
const roots = args.filter((a, i) => !a.startsWith('--') && !VALUE_FLAGS.includes(args[i - 1]));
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
const PKG_FILES = /(^|\/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock)$/;
const RELEVANT = (posix) => CODE_EXT.test(posix) || PKG_FILES.test(posix);
const SKIP_DIRS = new Set(['.git', '.next', '.turbo', '.expo', '.vercel', '.output', 'coverage', '.cache', 'Pods', 'DerivedData']);
// Files up to FULL_BYTES are read whole. Bigger files are never skipped silently: their first and last
// EDGE_BYTES are scanned (payloads are appended at the end) and the file is reported as partially scanned.
const FULL_BYTES = 64 * 1024 * 1024;
const EDGE_BYTES = 1024 * 1024;
const withNM = flag('--include-node-modules');
const strict = flag('--strict');

const findings = [];
const started = Date.now();
const unscanned = []; // { file, reason }
let filesScanned = 0;
const SKIP_SELF = new Set([resolve(SELF), resolve(sigFile)]);
const EXCLUDE = new Set(optAll('--exclude').map((d) => resolve(d)));
const reposOut = opt('--repos-out', null);
const gitRoots = [];
// Defuse's own inert test samples, identified by exact SHA-256 only (a path or marker could be faked; an exact copy of
// an inert file is inert). They are listed separately and never counted as findings.
const INERT = new Set(flag('--scan-samples') ? [] : SIG.inertSamples || []);
const samples = [];
const isSample = (buf, label) => {
  if (!INERT.size || !INERT.has(createHash('sha256').update(buf).digest('hex'))) return false;
  samples.push(label);
  return true;
};

// Spaces, tabs and the Unicode spaces an attacker could pad with instead (NBSP, en/em spaces, zero-width, ideographic, BOM).
const WS = '[ \\t\\u00A0\\u2000-\\u200B\\u3000\\uFEFF]';
const WS_RUN = new RegExp(`${WS}{200,}`);
const WS_LEAD = new RegExp(`^${WS}+`);

function readEdges(abs, size) {
  const fd = openSync(abs, 'r');
  try {
    const head = Buffer.alloc(EDGE_BYTES), tail = Buffer.alloc(EDGE_BYTES);
    readSync(fd, head, 0, EDGE_BYTES, 0);
    readSync(fd, tail, 0, EDGE_BYTES, size - EDGE_BYTES);
    return [head.toString('utf8'), tail.toString('utf8')];
  } finally { closeSync(fd); }
}

// Show invisible characters (bidi controls, zero-width) as \uXXXX so the excerpt itself can't mislead.
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const visible = (t) => t.replace(INVISIBLE, (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`);

function excerpt(line, idx) { return visible(rawExcerpt(line, idx)); }

function rawExcerpt(line, idx) {
  // Show where the match is without dumping a whole obfuscated payload into the terminal.
  const ws = line.search(WS_RUN);
  if (ws >= 0) {
    const tail = line.slice(ws).replace(WS_LEAD, '');
    return `${line.slice(0, Math.min(ws, 60))}⟨${line.length - line.trimEnd().length + (line.slice(ws).length - tail.length)} spaces⟩${tail.slice(0, 60)}…`;
  }
  const start = Math.max(0, idx - 40);
  return (start > 0 ? '…' : '') + line.slice(start, idx + 80) + (idx + 80 < line.length ? '…' : '');
}

function scanFile(abs, rel) {
  if (SKIP_SELF.has(resolve(abs))) return;
  const posix = rel.split(sep).join('/');
  // Only code, package.json and lockfiles are pattern-checked, so don't read images, databases or bundles at all.
  if (!RELEVANT(posix)) return;
  let st;
  try { st = statSync(abs); } catch (e) { unscanned.push({ file: posix, reason: `cannot stat (${e.code})` }); return; }
  if (st.size > FULL_BYTES) {
    let parts;
    try { parts = readEdges(abs, st.size); } catch (e) { unscanned.push({ file: posix, reason: `cannot read (${e.code})` }); return; }
    filesScanned++;
    unscanned.push({ file: posix, reason: `only the first and last ${EDGE_BYTES / 1048576} MiB of ${(st.size / 1048576).toFixed(0)} MiB were scanned` });
    scanText(parts[0], posix, 0);
    scanText(parts[1], posix, null);
    return;
  }
  let buf;
  try { buf = readFileSync(abs); } catch (e) { unscanned.push({ file: posix, reason: `cannot read (${e.code})` }); return; }
  filesScanned++;
  if (isSample(buf, posix)) return;
  scanText(buf.toString('utf8'), posix, 0);
}

// lineBase: offset for line numbers, or null when the text is a fragment whose line numbers are unknown.
function scanText(text, posix, lineBase) {
  const isConfig = CONFIG.test(posix);
  const isCode = CODE_EXT.test(posix);
  const longOk = ALLOW_LONG.some((r) => r.test(posix));

  if (lineBase === 0 && posix.endsWith('package.json') && PKG_RE) {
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
      findings.push({ file: posix, line: lineBase === null ? 0 : lineBase + n + 1, id: p.id, family: p.family, severity: p.severity, why: p.why, excerpt: excerpt(line, m.index) });
    }
  }
}

// Read every blob reachable from all refs, stashes and reflogs, without checking anything out.
// git only reads its object database here; hooks and fsmonitor are disabled in case the repo's config sets them.
function git(repo, gitArgs, input) {
  const r = spawnSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-C', repo, ...gitArgs],
    { input, maxBuffer: 1 << 30 });
  if (r.status !== 0) { console.error(`defuse: git ${gitArgs[0]} failed in ${repo}: ${r.stderr}`); process.exit(2); }
  return r.stdout;
}

function scanHistory(repo) {
  const wanted = (path) => CODE_EXT.test(path) || /(^|\/)package\.json$/.test(path);
  const paths = new Map(); // blob sha -> first path seen
  for (const line of git(repo, ['rev-list', '--all', '--reflog', '--objects']).toString('utf8').split('\n')) {
    const sp = line.indexOf(' ');
    if (sp < 0) continue;
    const sha = line.slice(0, sp), path = line.slice(sp + 1);
    if (wanted(path) && !paths.has(sha)) paths.set(sha, path);
  }
  if (paths.size === 0) return;
  const out = git(repo, ['cat-file', '--batch'], [...paths.keys()].join('\n') + '\n');
  let pos = 0;
  while (pos < out.length) {
    const nl = out.indexOf(10, pos);
    const [sha, type, size] = out.subarray(pos, nl).toString('utf8').split(' ');
    const len = Number(size);
    const body = out.subarray(nl + 1, nl + 1 + len);
    pos = nl + 1 + len + 1;
    if (type !== 'blob') continue;
    const label = `${paths.get(sha)}@${sha.slice(0, 12)}`;
    if (len > FULL_BYTES) { unscanned.push({ file: label, reason: 'larger than 64 MiB (history mode reads whole blobs only)' }); continue; }
    filesScanned++;
    if (isSample(body, label)) continue;
    const before = findings.length;
    scanText(body.toString('utf8'), paths.get(sha), 0);
    for (let i = before; i < findings.length; i++) {
      findings[i].file = label;
      findings[i].where = `git -C ${repo} log --all --reflog --oneline --find-object=${sha}`;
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
      if (e.name === '.git') { gitRoots.push(dir); continue; }
      if (SKIP_DIRS.has(e.name) || EXCLUDE.has(abs)) continue;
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
  if (flag('--git-history')) scanHistory(root);
  else if (lstatSync(root).isFile()) scanFile(root, relative(dirname(root), root));
  else walk(root, root);
}


// SARIF 2.1.0 for GitHub code scanning (Security tab) and other tools.
function toSarif(list) {
  const LEVEL = { critical: 'error', high: 'error', medium: 'warning' };
  const SCORE = { critical: '9.5', high: '8.0', medium: '5.0' };
  const rules = new Map();
  for (const f of list) if (!rules.has(f.id)) rules.set(f.id, {
    id: f.id, name: f.id, shortDescription: { text: f.why.slice(0, 120) }, fullDescription: { text: f.why },
    helpUri: 'https://github.com/amalikmuhd/defuse',
    properties: { tags: ['security', 'supply-chain'], 'security-severity': SCORE[f.severity] },
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Defuse', informationUri: 'https://github.com/amalikmuhd/defuse', version: SIG.version, rules: [...rules.values()] } },
      results: list.map((f) => ({
        ruleId: f.id, level: LEVEL[f.severity],
        message: { text: `${f.why} Excerpt: ${f.excerpt}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file.split('@')[0] }, region: { startLine: Math.max(f.line, 1) } } }],
      })),
    }],
  };
}

const shown = findings.filter((f) => RANK[f.severity] >= MIN);
if (opt('--sarif')) writeFileSync(opt('--sarif'), JSON.stringify(toSarif(shown), null, 2));
if (reposOut) writeFileSync(reposOut, gitRoots.map((d) => d + '\n').join(''));

// Signatures are dated YYYY.MM.DD[.N]. New variants appear; warn when the file is old.
const sigDate = new Date(String(SIG.version).split('.').slice(0, 3).join('-'));
const ageDays = Math.floor((Date.now() - sigDate) / 86400000);
if (ageDays > 60) console.error(`defuse: signatures are ${ageDays} days old. Update: git -C ~/.defuse pull (or /plugin update in Claude Code).`);
if (flag('--json')) {
  console.log(JSON.stringify({ signaturesVersion: SIG.version, filesScanned, findings: shown, unscanned, inertSamples: samples }, null, 2));
} else {
  console.log(`defuse scan · signatures ${SIG.version} · ${filesScanned} code/package files scanned in ${((Date.now() - started) / 1000).toFixed(1)}s`);
  if (unscanned.length) {
    console.log(`\n${unscanned.length} file(s) not fully scanned${strict ? ' (--strict: counts as a finding)' : ''}:`);
    for (const u of unscanned.slice(0, 20)) console.log(`  UNSCANNED ${u.file}: ${u.reason}`);
    if (unscanned.length > 20) console.log(`  … and ${unscanned.length - 20} more (see --json)`);
  }
  if (samples.length) console.log(`\nSkipped ${samples.length} known Defuse test sample(s) (inert, exact SHA-256 match), e.g. ${samples[0]}`);
  if (shown.length === 0) {
    console.log('No findings at or above the chosen severity. (Not found ≠ proven clean: see the report.)');
  } else {
    const order = (a, b) => RANK[b.severity] - RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line;
    for (const f of shown.sort(order)) {
      console.log(`\n[${f.severity.toUpperCase()}] ${f.id}  ${f.file}${f.line ? ':' + f.line : ''}`);
      console.log(`  ${f.why}`);
      console.log(`  ${f.excerpt}`);
      if (f.where) console.log(`  commits: ${f.where}`);
    }
    console.log(`\n${shown.length} finding(s). Do NOT install, build, run dev or test in this tree until they are resolved.`);
  }
}
process.exit(shown.length || (strict && unscanned.length) ? 1 : 0);
