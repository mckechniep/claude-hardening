#!/usr/bin/env node
/**
 * Trust a command in ~/.claude/command-allowlist.json.
 *
 * Commands added here pass deny-destructive.js and network-egress.js even when
 * they would otherwise be blocked — the operator's persistent "I know, run it"
 * escape hatch. For a one-off, prefer typing `! <command>` in Claude Code
 * instead (that runs as you and bypasses the hooks without a lasting rule).
 *
 * Usage:
 *   allow-command 'rm -rf $BUILD_DIR'                # trust an exact command
 *   allow-command --pattern '^curl https://internal\.corp/'  # trust a regex
 *   allow-command --list                             # show current entries
 *   allow-command --yes 'make clean'                 # skip confirmation
 *   allow-command --dry-run 'terraform destroy'      # show plan, write nothing
 *
 * Exact entries are matched after whitespace normalization; patterns are raw
 * JS regex tested against the literal command. The file is backed up to
 * command-allowlist.json.bak.<timestamp> before every write.
 *
 * SECURITY: this file is write-protected from the agent on every tool surface
 * (file-access, sandbox-exec, mcp-guard). Run this tool as yourself — via `!`
 * in Claude Code, or from a normal shell — never let the agent invoke it.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');

const ALLOWLIST = process.env.CLAUDE_HARDENING_CMD_ALLOWLIST
  || path.join(os.homedir(), '.claude', 'command-allowlist.json');

// ── arg parsing ──────────────────────────────────────────────────────

function usage(exitCode = 0) {
  const msg = [
    'Usage: allow-command [--pattern] [--list] [--yes] [--dry-run] <command>',
    '',
    'Trusts a command so deny-destructive and network-egress let it through.',
    'For a one-off, prefer `! <command>` in Claude Code instead.',
    '',
    'Flags:',
    '  -p, --pattern   Treat the argument as a JS regex (matched against the command)',
    '  -l, --list      List current allowlist entries and exit',
    '  -y, --yes       Skip confirmation prompt',
    '      --dry-run   Show what would change; write nothing',
    '  -h, --help      This message',
    '',
    'Examples:',
    "  allow-command 'rm -rf $BUILD_DIR'",
    "  allow-command --pattern '^make (clean|distclean)$'",
    '  allow-command --list',
    '',
    `Allowlist: ${ALLOWLIST}`,
  ].join('\n');
  process.stderr.write(msg + '\n');
  process.exit(exitCode);
}

const argv = process.argv.slice(2);
let asPattern = false;
let listOnly = false;
let skipConfirm = false;
let dryRun = false;
const items = [];
for (const a of argv) {
  if (a === '-h' || a === '--help') usage(0);
  else if (a === '-p' || a === '--pattern') asPattern = true;
  else if (a === '-l' || a === '--list') listOnly = true;
  else if (a === '-y' || a === '--yes') skipConfirm = true;
  else if (a === '--dry-run') dryRun = true;
  else if (a === '--') continue;
  else items.push(a);
}

// ── load current allowlist ───────────────────────────────────────────

let cfg = { allowedCommands: [], allowedPatterns: [] };
try {
  const raw = fs.readFileSync(ALLOWLIST, 'utf8');
  cfg = JSON.parse(raw);
} catch (err) {
  if (err.code !== 'ENOENT') {
    process.stderr.write(`Failed to read ${ALLOWLIST}: ${err.message}\n`);
    process.exit(1);
  }
  // ENOENT: start from an empty allowlist (created on first write).
}
if (!Array.isArray(cfg.allowedCommands)) cfg.allowedCommands = [];
if (!Array.isArray(cfg.allowedPatterns)) cfg.allowedPatterns = [];

// ── colors ───────────────────────────────────────────────────────────

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const green = (s) => useColor ? `\x1b[32m${s}\x1b[0m` : s;
const yellow = (s) => useColor ? `\x1b[33m${s}\x1b[0m` : s;
const dim = (s) => useColor ? `\x1b[2m${s}\x1b[0m` : s;

// ── --list ───────────────────────────────────────────────────────────

if (listOnly) {
  console.log(`Allowlist: ${dim(ALLOWLIST)}`);
  console.log('');
  console.log(`Exact commands (${cfg.allowedCommands.length}):`);
  for (const c of cfg.allowedCommands) console.log(`  ${green('•')} ${c}`);
  if (cfg.allowedCommands.length === 0) console.log(dim('  (none)'));
  console.log('');
  console.log(`Patterns (${cfg.allowedPatterns.length}):`);
  for (const p of cfg.allowedPatterns) console.log(`  ${yellow('•')} ${p}`);
  if (cfg.allowedPatterns.length === 0) console.log(dim('  (none)'));
  process.exit(0);
}

if (items.length === 0) usage(1);

// ── validate patterns compile ────────────────────────────────────────

if (asPattern) {
  for (const p of items) {
    try {
      new RegExp(p);
    } catch (err) {
      process.stderr.write(`Invalid regex: ${p}\n  ${err.message}\n`);
      process.exit(2);
    }
  }
}

// ── classify each input ──────────────────────────────────────────────

const norm = (s) => String(s).replace(/\s+/g, ' ').trim();
const targetList = asPattern ? cfg.allowedPatterns : cfg.allowedCommands;
const label = asPattern ? 'pattern' : 'command';
const existingNorm = new Set(
  asPattern ? cfg.allowedPatterns : cfg.allowedCommands.map(norm)
);

const toAdd = [];
const alreadyPresent = [];
for (const item of items) {
  const key = asPattern ? item : norm(item);
  if (existingNorm.has(key) || toAdd.some(t => (asPattern ? t : norm(t)) === key)) {
    alreadyPresent.push(item);
  } else {
    toAdd.push(item);
  }
}

// ── show plan ────────────────────────────────────────────────────────

console.log(`Allowlist: ${dim(ALLOWLIST)}`);
console.log(`Currently ${cfg.allowedCommands.length} command(s), ${cfg.allowedPatterns.length} pattern(s).`);
console.log('');

if (alreadyPresent.length > 0) {
  console.log('Already present (no change needed):');
  for (const c of alreadyPresent) console.log(`  ${yellow('•')} ${c}`);
  console.log('');
}

if (toAdd.length === 0) {
  console.log(green('Nothing to add. ✓'));
  process.exit(0);
}

console.log(`To add as ${label}:`);
for (const c of toAdd) console.log(`  ${green('+')} ${c}`);
console.log('');

if (asPattern) {
  console.log(yellow('⚠ Patterns are powerful — a loose regex is a security hole.'));
  console.log(dim('  Anchor with ^ and keep it as specific as you can.'));
  console.log('');
}

if (dryRun) {
  console.log(dim('--dry-run: no changes written.'));
  process.exit(0);
}

// ── confirm + write ──────────────────────────────────────────────────

function writeAllowlist() {
  if (fs.existsSync(ALLOWLIST)) {
    const ts = new Date().toISOString().replace(/[:.]/g, '').slice(0, 15);
    const backup = `${ALLOWLIST}.bak.${ts}`;
    try {
      fs.copyFileSync(ALLOWLIST, backup);
      console.log(`  ${dim('Backup: ' + backup)}`);
    } catch (err) {
      process.stderr.write(`Failed to back up ${ALLOWLIST}: ${err.message}\n`);
      process.exit(1);
    }
  }

  for (const c of toAdd) targetList.push(c);

  try {
    fs.mkdirSync(path.dirname(ALLOWLIST), { recursive: true });
    fs.writeFileSync(ALLOWLIST, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
  } catch (err) {
    process.stderr.write(`Failed to write ${ALLOWLIST}: ${err.message}\n`);
    process.exit(1);
  }

  console.log(`${green('✓ Wrote')} ${ALLOWLIST}`);
  console.log(`  ${dim('Added ' + toAdd.length + ' ' + label + '(s).')}`);
  console.log('');
  console.log(dim('Hooks re-read this file on every invocation — no restart needed.'));
}

if (skipConfirm || !process.stdout.isTTY) {
  writeAllowlist();
  process.exit(0);
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
rl.question(`Trust ${toAdd.length} ${label}(s)? [y/N] `, answer => {
  rl.close();
  if (/^[Yy]/.test(answer.trim())) {
    writeAllowlist();
    process.exit(0);
  }
  console.log(yellow('Aborted. No changes written.'));
  process.exit(0);
});
