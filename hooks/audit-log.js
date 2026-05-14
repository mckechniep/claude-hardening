#!/usr/bin/env node
/**
 * Audit Log Hook (PostToolUse:Bash,Write,Edit)
 *
 * Appends a JSONL entry to ~/.claude/audit.log for every tool use. Each entry
 * is hash-chained to the previous one — `prev` holds SHA-256 of the previous
 * line, and `hash` covers the current entry's content. Any tampering breaks
 * the chain at the modified entry, detectable by `tests/verify-audit.js`.
 *
 * The audit log is also protected from agent writes by file-access.js (which
 * blocks Read/Write/Edit/Glob/Bash paths to ~/.claude/audit.log) and by
 * sandbox-exec.js (which binds /dev/null over the file inside bwrap). The
 * hook's own writes happen outside the sandbox so they succeed normally.
 *
 * Log format (one JSON object per line):
 *   {
 *     "ts":      "2026-04-06T15:00:00.000Z",
 *     "tool":    "Bash",
 *     "command": "git status",        // Bash only
 *     "file":    "/path/to/file.js",  // Write/Edit only
 *     "exit":    0,                    // Bash: exit code of the command
 *     "prev":    "<hex>",              // SHA-256 of previous entry
 *     "hash":    "<hex>"               // SHA-256 of this entry sans `hash`
 *   }
 *
 * Exit codes:
 *   0  — always (this hook never blocks)
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const LOG_PATH = path.join(os.homedir(), '.claude', 'audit.log');
const ROTATED_PATH = LOG_PATH + '.1';
const MAX_LOG_SIZE = 10 * 1024 * 1024; // 10MB — rotate when exceeded
const MAX_STDIN = 1024 * 1024;
const GENESIS_HASH = '0'.repeat(64);

// ── Hash chain helpers ─────────────────────────────────────────────────

function sha256(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

// Read the last line of a file efficiently. Reads at most 64KB from the
// tail rather than the whole file, so audit-log latency stays constant
// regardless of how large the log has grown.
function readLastLine(filePath) {
  let stat;
  try { stat = fs.statSync(filePath); } catch { return null; }
  if (stat.size === 0) return null;

  const bufSize = Math.min(stat.size, 64 * 1024);
  const buf = Buffer.alloc(bufSize);
  const fd = fs.openSync(filePath, 'r');
  try {
    fs.readSync(fd, buf, 0, bufSize, stat.size - bufSize);
  } finally {
    fs.closeSync(fd);
  }

  let text = buf.toString('utf8');
  if (text.endsWith('\n')) text = text.slice(0, -1);
  const lastNl = text.lastIndexOf('\n');
  return lastNl === -1 ? text : text.slice(lastNl + 1);
}

// Get the hash of the most recent prior entry to seed the new entry's `prev`.
// Falls back across rotation: if audit.log was just rotated and is empty, we
// look at audit.log.1 so the chain doesn't break at the rotation boundary.
function getPreviousHash() {
  for (const candidate of [LOG_PATH, ROTATED_PATH]) {
    const lastLine = readLastLine(candidate);
    if (!lastLine) continue;
    try {
      const parsed = JSON.parse(lastLine);
      if (typeof parsed.hash === 'string' && parsed.hash.length === 64) {
        return parsed.hash;
      }
    } catch { /* malformed line — fall through */ }
  }
  return GENESIS_HASH;
}

// ── Main ───────────────────────────────────────────────────────────────

let data = '';
process.stdin.setEncoding('utf8');

process.stdin.on('data', chunk => {
  if (data.length < MAX_STDIN) {
    const remaining = MAX_STDIN - data.length;
    data += chunk.substring(0, remaining);
  }
});

process.stdin.on('end', () => {
  let input;
  try {
    input = JSON.parse(data);
  } catch {
    process.exit(0);
  }

  const toolName = input.tool_name || '';
  const toolInput = input.tool_input || {};
  const toolResponse = input.tool_response || {};

  const entry = {
    ts: new Date().toISOString(),
    tool: toolName,
  };

  if (toolName === 'Bash') {
    entry.command = (toolInput.command || '').substring(0, 500);
    if (typeof toolResponse.exit_code === 'number') {
      entry.exit = toolResponse.exit_code;
    }
  } else if (toolName === 'Write' || toolName === 'Edit') {
    entry.file = toolInput.file_path || '';
  }

  try {
    // Rotate if log exceeds size limit. This crosses a chain boundary:
    // getPreviousHash() falls back to ROTATED_PATH so the new audit.log
    // still chains forward from the last entry of the rotated file.
    try {
      const stat = fs.statSync(LOG_PATH);
      if (stat.size > MAX_LOG_SIZE) {
        try { fs.unlinkSync(ROTATED_PATH); } catch { /* no previous rotation */ }
        fs.renameSync(LOG_PATH, ROTATED_PATH);
      }
    } catch {
      // Log file doesn't exist yet — that's fine
    }

    entry.prev = getPreviousHash();
    // Hash covers all fields including `prev`. We compute over the entry
    // BEFORE adding `hash` itself so verifiers can rebuild the same input.
    entry.hash = sha256(JSON.stringify(entry));
    fs.appendFileSync(LOG_PATH, JSON.stringify(entry) + '\n', 'utf8');
  } catch {
    // Silently fail — never block the agent due to a logging failure
  }

  process.exit(0);
});

process.stdin.on('error', () => {
  process.exit(0);
});
