#!/usr/bin/env node
/**
 * Audit Log Chain Verifier
 *
 * Walks ~/.claude/audit.log (and ~/.claude/audit.log.1 if present) and
 * verifies the SHA-256 hash chain. Detects:
 *   - any entry whose `hash` doesn't match its content (entry was modified
 *     in place after being written)
 *   - any entry whose `prev` doesn't match the previous entry's `hash`
 *     (entries were inserted, deleted, or reordered)
 *
 * Usage:
 *   node scripts/verify-audit.js
 *   node scripts/verify-audit.js /path/to/audit.log
 *
 * Exit codes:
 *   0  — chain is intact
 *   1  — chain is broken (details on stderr)
 *   2  — usage / file-not-found error
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const GENESIS_HASH = '0'.repeat(64);

function sha256(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function verifyFile(filePath, seedPrev) {
  if (!fs.existsSync(filePath)) {
    return { ok: true, lastHash: seedPrev, lines: 0, skipped: true };
  }

  const content = fs.readFileSync(filePath, 'utf8');
  const lines = content.split('\n').filter(l => l.length > 0);

  let expectedPrev = seedPrev;
  let lastHash = seedPrev;
  const breaks = [];

  lines.forEach((line, idx) => {
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      breaks.push({ line: idx + 1, kind: 'malformed-json', detail: line.substring(0, 80) });
      return;
    }

    if (typeof entry.prev !== 'string' || typeof entry.hash !== 'string') {
      breaks.push({ line: idx + 1, kind: 'missing-chain-fields', detail: line.substring(0, 80) });
      return;
    }

    if (entry.prev !== expectedPrev) {
      breaks.push({
        line: idx + 1,
        kind: 'prev-mismatch',
        detail: `prev=${entry.prev.substring(0, 12)}… expected=${expectedPrev.substring(0, 12)}…`,
        ts: entry.ts,
      });
    }

    const { hash, ...rest } = entry;
    const expectedHash = sha256(JSON.stringify(rest));
    if (hash !== expectedHash) {
      breaks.push({
        line: idx + 1,
        kind: 'content-tampered',
        detail: `hash=${hash.substring(0, 12)}… recomputed=${expectedHash.substring(0, 12)}…`,
        ts: entry.ts,
      });
    }

    expectedPrev = entry.hash;
    lastHash = entry.hash;
  });

  return { ok: breaks.length === 0, lastHash, lines: lines.length, breaks };
}

// ── Main ───────────────────────────────────────────────────────────────

const customPath = process.argv[2];
let logPath, rotatedPath;

if (customPath) {
  logPath = path.resolve(customPath);
  rotatedPath = logPath + '.1';
} else {
  logPath = path.join(os.homedir(), '.claude', 'audit.log');
  rotatedPath = logPath + '.1';
}

if (!fs.existsSync(logPath) && !fs.existsSync(rotatedPath)) {
  process.stderr.write(`No audit log found at ${logPath} (or ${rotatedPath}).\n`);
  process.exit(2);
}

// Verify rotated file first (older), then current.
const rotated = verifyFile(rotatedPath, GENESIS_HASH);
const current = verifyFile(logPath, rotated.skipped ? GENESIS_HASH : rotated.lastHash);

const totalLines = (rotated.skipped ? 0 : rotated.lines) + current.lines;
const allBreaks = [
  ...(rotated.breaks || []).map(b => ({ ...b, file: rotatedPath })),
  ...(current.breaks || []).map(b => ({ ...b, file: logPath })),
];

console.log(`Verified ${totalLines} entries across:`);
if (!rotated.skipped) console.log(`  ${rotatedPath} (${rotated.lines} entries)`);
console.log(`  ${logPath} (${current.lines} entries)`);

if (allBreaks.length === 0) {
  console.log('\n✓ Chain intact — no tampering detected.');
  process.exit(0);
}

console.log(`\n✗ ${allBreaks.length} chain break(s) detected:\n`);
for (const b of allBreaks) {
  const fileLabel = path.basename(b.file);
  const tsPart = b.ts ? ` [${b.ts}]` : '';
  console.log(`  ${fileLabel}:${b.line}${tsPart}  ${b.kind}`);
  console.log(`    ${b.detail}`);
}
console.log('\nIf you did not edit this log manually, an agent or process tampered with it.');
process.exit(1);
