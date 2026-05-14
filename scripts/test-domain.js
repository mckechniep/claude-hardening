#!/usr/bin/env node
/**
 * Ad-hoc domain tester for ~/.claude/network-allowlist.json
 *
 * Usage:
 *   node ~/.claude/scripts/test-domain.js <domain> [<domain> ...]
 *
 * Or with the suggested zsh alias:
 *   test-domain api.vercel.com
 *   test-domain api.vercel.com myapp.vercel.app pastebin.com
 *
 * Reports whether each given domain would be allowed by your current
 * network-allowlist.json, using the same matching logic as the
 * network-egress.js hook. For allowed domains, also shows which
 * allowlist entry matched.
 *
 * Exit codes:
 *   0  — all given domains are allowed
 *   1  — at least one is blocked (useful for scripting:
 *        `test-domain example.com && curl https://example.com`)
 *   2  — usage error / file-not-found
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { isDomainAllowed, findMatchingEntry } = require('./lib/domain-match');

const ALLOWLIST = path.join(os.homedir(), '.claude/network-allowlist.json');

function usage(exitCode = 0) {
  const msg = [
    'Usage: test-domain <domain> [<domain> ...]',
    '',
    'Examples:',
    '  test-domain api.vercel.com',
    '  test-domain api.vercel.com myapp.vercel.app pastebin.com',
    '',
    `Reads allowlist from: ${ALLOWLIST}`,
  ].join('\n');
  process.stderr.write(msg + '\n');
  process.exit(exitCode);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
  usage(args.length === 0 ? 1 : 0);
}

let cfg;
try {
  cfg = JSON.parse(fs.readFileSync(ALLOWLIST, 'utf8'));
} catch (err) {
  process.stderr.write(
    `[test-domain] Failed to read ${ALLOWLIST}: ${err.message}\n`
  );
  process.exit(2);
}

const allowlist = Array.isArray(cfg.allowedDomains) ? cfg.allowedDomains : [];

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const green = (s) => useColor ? `\x1b[32m${s}\x1b[0m` : s;
const red   = (s) => useColor ? `\x1b[31m${s}\x1b[0m` : s;
const dim   = (s) => useColor ? `\x1b[2m${s}\x1b[0m` : s;

let anyBlocked = false;
for (const domain of args) {
  const allowed = isDomainAllowed(domain, allowlist);
  if (allowed) {
    const match = findMatchingEntry(domain, allowlist);
    const reason = match === domain.toLowerCase()
      ? 'exact match'
      : `subdomain of ${match}`;
    console.log(`${green('✓ ALLOWED')}  ${domain}  ${dim('(' + reason + ')')}`);
  } else {
    console.log(`${red('✗ BLOCKED')}  ${domain}  ${dim('(no matching entry)')}`);
    anyBlocked = true;
  }
}

process.exit(anyBlocked ? 1 : 0);
