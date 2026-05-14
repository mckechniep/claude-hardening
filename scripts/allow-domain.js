#!/usr/bin/env node
/**
 * Add domains to ~/.claude/network-allowlist.json.
 *
 * Usage:
 *   node ~/.claude/scripts/allow-domain.js <domain> [<domain> ...]
 *   node ~/.claude/scripts/allow-domain.js --yes <domain>     # skip confirmation
 *   node ~/.claude/scripts/allow-domain.js --dry-run <domain> # show plan, write nothing
 *
 * Or with the suggested zsh alias:
 *   allow-domain api.vercel.com
 *   allow-domain api.vercel.com myapp.vercel.app pastebin.com
 *
 * Idempotent: if a domain is already allowed (exact or via subdomain match
 * against an existing parent like github.com), it's skipped with a note.
 * The resulting allowlist is sorted alphabetically. The previous file is
 * backed up to network-allowlist.json.bak.<timestamp> before writing.
 *
 * Wildcard input (e.g. *.foo.com) is rewritten to the bare parent (foo.com)
 * because the matcher already includes all subdomains of any listed entry.
 *
 * Shares matching logic with ./lib/domain-match.js so that "would this be
 * redundant?" matches the network-egress.js hook behavior.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');

const { isDomainAllowed, findMatchingEntry } = require('./lib/domain-match');

const ALLOWLIST = path.join(os.homedir(), '.claude/network-allowlist.json');

// ── arg parsing ──────────────────────────────────────────────────────

function usage(exitCode = 0) {
  const msg = [
    'Usage: allow-domain [--yes] [--dry-run] <domain> [<domain> ...]',
    '',
    'Adds one or more domains to ~/.claude/network-allowlist.json.',
    'Skips domains already covered by an existing entry.',
    '',
    'Flags:',
    '  -y, --yes      Skip confirmation prompt',
    '      --dry-run  Show what would change; write nothing',
    '  -h, --help     This message',
    '',
    'Examples:',
    '  allow-domain api.vercel.com',
    '  allow-domain --yes pypi.org files.pythonhosted.org',
    '  allow-domain --dry-run hub.docker.com',
    '',
    `Allowlist: ${ALLOWLIST}`,
  ].join('\n');
  process.stderr.write(msg + '\n');
  process.exit(exitCode);
}

const argv = process.argv.slice(2);
let skipConfirm = false;
let dryRun = false;
const domains = [];
for (const a of argv) {
  if (a === '-h' || a === '--help') usage(0);
  else if (a === '-y' || a === '--yes') skipConfirm = true;
  else if (a === '--dry-run') dryRun = true;
  else if (a.startsWith('-')) {
    process.stderr.write(`Unknown flag: ${a}\n`);
    usage(2);
  } else {
    domains.push(a);
  }
}
if (domains.length === 0) usage(1);

// Strip a leading "*." — the matcher already includes all subdomains of any
// listed entry (via endsWith match in lib/domain-match.js), so "*.foo.com"
// and "foo.com" are equivalent. Surface the rewrite so the operator learns
// the convention.
const wildcardRewrites = [];
for (let i = 0; i < domains.length; i++) {
  if (domains[i].startsWith('*.')) {
    const stripped = domains[i].slice(2);
    wildcardRewrites.push({ from: domains[i], to: stripped });
    domains[i] = stripped;
  }
}

// Basic sanity check on each input.
const DOMAIN_PATTERN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
for (const d of domains) {
  if (!DOMAIN_PATTERN.test(d)) {
    process.stderr.write(`Invalid domain: ${d}\n`);
    process.stderr.write('Expected format: example.com or sub.example.com (no scheme, no path).\n');
    process.stderr.write('To allow all subdomains of a parent, just add the parent:\n');
    process.stderr.write('  allow-domain example.com   # also covers www.example.com, api.example.com, ...\n');
    process.exit(2);
  }
}

// ── load current allowlist ───────────────────────────────────────────

let cfg;
try {
  cfg = JSON.parse(fs.readFileSync(ALLOWLIST, 'utf8'));
} catch (err) {
  process.stderr.write(`Failed to read ${ALLOWLIST}: ${err.message}\n`);
  process.exit(1);
}

const existing = Array.isArray(cfg.allowedDomains) ? cfg.allowedDomains : [];

// ── classify each input ──────────────────────────────────────────────

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const green = (s) => useColor ? `\x1b[32m${s}\x1b[0m` : s;
const yellow = (s) => useColor ? `\x1b[33m${s}\x1b[0m` : s;
const dim = (s) => useColor ? `\x1b[2m${s}\x1b[0m` : s;

const toAdd = [];
const alreadyCovered = [];
const seen = new Set(existing.map(d => d.toLowerCase()));

for (const d of domains) {
  const lc = d.toLowerCase();
  if (isDomainAllowed(lc, existing)) {
    const match = findMatchingEntry(lc, existing);
    alreadyCovered.push({ domain: lc, match });
  } else if (seen.has(lc) || toAdd.includes(lc)) {
    // de-dup within this invocation
    continue;
  } else {
    toAdd.push(lc);
    seen.add(lc);
  }
}

// ── show plan ────────────────────────────────────────────────────────

console.log(`Allowlist: ${dim(ALLOWLIST)}`);
console.log(`Currently has ${existing.length} entries.`);
console.log('');

if (wildcardRewrites.length > 0) {
  console.log('Wildcard rewrites (matcher already covers subdomains):');
  for (const { from, to } of wildcardRewrites) {
    console.log(`  ${dim('•')} ${from} → ${to}`);
  }
  console.log('');
}

if (alreadyCovered.length > 0) {
  console.log('Already covered (no change needed):');
  for (const { domain, match } of alreadyCovered) {
    const reason = domain === match ? 'exact match' : `subdomain of ${match}`;
    console.log(`  ${yellow('•')} ${domain}  ${dim('(' + reason + ')')}`);
  }
  console.log('');
}

if (toAdd.length === 0) {
  console.log(green('Nothing to add. ✓'));
  process.exit(0);
}

console.log('To add:');
for (const d of toAdd) console.log(`  ${green('+')} ${d}`);
console.log('');

if (dryRun) {
  console.log(dim('--dry-run: no changes written.'));
  process.exit(0);
}

// ── confirm + write ──────────────────────────────────────────────────

function writeAllowlist() {
  // Backup
  const ts = new Date().toISOString().replace(/[:.]/g, '').slice(0, 15);
  const backup = `${ALLOWLIST}.bak.${ts}`;
  try {
    fs.copyFileSync(ALLOWLIST, backup);
  } catch (err) {
    process.stderr.write(`Failed to back up ${ALLOWLIST}: ${err.message}\n`);
    process.exit(1);
  }

  const merged = Array.from(new Set([...existing.map(d => d.toLowerCase()), ...toAdd]));
  merged.sort();

  cfg.allowedDomains = merged;
  fs.writeFileSync(ALLOWLIST, JSON.stringify(cfg, null, 2) + '\n', 'utf8');

  console.log(`${green('✓ Wrote')} ${ALLOWLIST}`);
  console.log(`  ${dim('Backup: ' + backup)}`);
  console.log(`  ${dim('Now ' + merged.length + ' entries (added ' + toAdd.length + ').')}`);
  console.log('');
  console.log(dim('Hooks re-read this file on every invocation — no restart needed.'));
}

if (skipConfirm || !process.stdout.isTTY) {
  writeAllowlist();
  process.exit(0);
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
rl.question(`Add ${toAdd.length} domain(s) to allowlist? [y/N] `, answer => {
  rl.close();
  if (/^[Yy]/.test(answer.trim())) {
    writeAllowlist();
    process.exit(0);
  }
  console.log(yellow('Aborted. No changes written.'));
  process.exit(0);
});
