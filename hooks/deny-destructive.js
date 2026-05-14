#!/usr/bin/env node
/**
 * Deny Destructive Commands Hook (PreToolUse:Bash)
 *
 * Two-tier protection for AI agent shell access:
 *   HARD BLOCK — commands that are never safe for autonomous execution
 *   WARN+STOP  — commands that are legitimate but require human intent
 *
 * Exit codes:
 *   0  — command is safe, pass through
 *   2  — command is blocked (message on stderr shown to the agent)
 */

'use strict';

const MAX_STDIN = 1024 * 1024;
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
    process.stdout.write(data);
    process.exit(0);
  }

  const cmd = (input.tool_input?.command || '').trim();
  if (!cmd) {
    process.stdout.write(data);
    process.exit(0);
  }

  // Defensive normalization for common bypass tricks:
  //   - drop backslash-newline line continuations
  //   - collapse whitespace (and tabs that look like spaces)
  //   - iteratively strip paired single/double quotes that wrap any
  //     non-quote content. After this, `r''m -rf /`, `"r""m" -rf /`,
  //     `"rm" -rf /`, and `r"m" -rf /` all reduce to `rm -rf /`.
  // We do NOT do full shell parsing — that's the sandbox's job. This just
  // closes the cheapest evasion holes against the regex tier.
  let normalized = cmd
    .replace(/\\\r?\n/g, ' ')
    .replace(/\s+/g, ' ');
  for (let i = 0; i < 4; i++) {
    const next = normalized.replace(/(["'])([^"']*)\1/g, '$2');
    if (next === normalized) break;
    normalized = next;
  }

  // Surface flag for obfuscation indicators. We still run the regex tiers
  // against the literal command — the obfuscation check just adds a
  // STOP+escalate path when the command appears to be hiding intent.
  // Only fire on eval/base64-decode forms that actually execute something:
  // a quote, dollar-paren, or backtick after the keyword. Plain `eval` /
  // `base64 -d` mentioned inside a HEREDOC or commit message stays clean.
  const obfuscation = [
    { pattern: /(?:^|[;&|]|\s)eval\s+["'$`]/, desc: 'eval invoked with quoted/substituted argument' },
    { pattern: /\bbase64\s+(-d|--decode|-D)\b[^|]*\|\s*(sh|bash|zsh|node|python|ruby|perl)\b/, desc: 'base64 decode piped to shell' },
    { pattern: /\bxxd\s+-r\b[^|]*\|\s*(sh|bash|zsh|node|python|ruby|perl)\b/, desc: 'hex decode piped to shell' },
    { pattern: /\b(printf|echo)\s+['"][\\x][0-9a-f][^|]*\|\s*(sh|bash|zsh)/i, desc: 'hex/escape payload piped to shell' },
    { pattern: /\$\([^)]*(curl|wget|base64\s+(-d|--decode))[^)]*\)/, desc: 'command substitution with network/decode primitive' },
    { pattern: /`[^`]*(curl|wget|base64\s+(-d|--decode))[^`]*`/, desc: 'backtick substitution with network/decode primitive' },
  ];

  for (const rule of obfuscation) {
    if (rule.pattern.test(normalized)) {
      process.stderr.write(
        '[deny-destructive] STOPPED: ' + rule.desc + '\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'Disguised intent. Run it yourself if legitimate:\n' +
        '  ! ' + cmd.substring(0, 300) + '\n'
      );
      process.exit(2);
    }
  }

  // ── TIER 1: HARD BLOCK ──────────────────────────────────────────────
  // These are never legitimate when run by an AI agent autonomously.

  const hardBlock = [
    { pattern: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive\b.*--force|-[a-zA-Z]*f[a-zA-Z]*r)\s+[/~]/, desc: 'recursive force-delete at root or home' },
    // Catch `rm -rf .`, `rm -rf ..`, `rm -rf ./`, `rm -rf ./*`, `rm -rf ../*`.
    // These wipe the current directory or its parent — usually the project.
    { pattern: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive\b.*--force|-[a-zA-Z]*f[a-zA-Z]*r)\s+\.{1,2}(\/(\*)?)?(\s|$)/, desc: 'recursive force-delete current/parent directory' },
    // Wildcard recursive delete anywhere in the command (was anchored to end-of-line).
    { pattern: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive\b.*--force|-[a-zA-Z]*f[a-zA-Z]*r)\s+(?:[^\s]+\s+)*\*/, desc: 'recursive force-delete wildcard' },
    { pattern: /\bmkfs\b/, desc: 'filesystem format' },
    { pattern: /\bdd\s+if=/, desc: 'raw disk write' },
    { pattern: /:\(\)\{\s*:\|:&\s*\}\s*;/, desc: 'fork bomb' },
    { pattern: />\s*\/dev\/[sh]d[a-z]/, desc: 'overwrite disk device' },
    { pattern: /\bshred\s+/, desc: 'secure file destruction' },
    { pattern: /\bwipefs\b/, desc: 'wipe filesystem signatures' },
    // find with destructive actions — common bypass of rm patterns.
    { pattern: /\bfind\b[^|;&]*\s-delete\b/, desc: 'find -delete (recursive deletion)' },
    { pattern: /\bfind\b[^|;&]*\s-exec\s+rm\b/, desc: 'find -exec rm (recursive deletion)' },
    { pattern: /\bfind\b[^|;&]*\s-exec\s+(unlink|shred|truncate)\b/, desc: 'find -exec destructive command' },
    // Direct inode unlinking and zero-length truncation.
    { pattern: /(?:^|[;&|]|\s)unlink\s+/, desc: 'direct inode unlink' },
    { pattern: /\btruncate\s+(-s\s*0|--size[ =]0)\b/, desc: 'file truncation to zero bytes' },
    // Move into /dev/null/zero — equivalent to deletion.
    { pattern: /\bmv\s+[^|;&]+\s+\/dev\/(null|zero|random|urandom)\b/, desc: 'move to /dev/null (deletion)' },
  ];

  for (const rule of hardBlock) {
    if (rule.pattern.test(normalized)) {
      process.stderr.write(
        '[deny-destructive] BLOCKED: ' + rule.desc + '\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'This command is never safe to run autonomously.\n'
      );
      process.exit(2);
    }
  }

  // ── TIER 2: WARN + STOP ────────────────────────────────────────────
  // Legitimate commands that require human intent. The agent is told to
  // instruct the user to run them manually with the ! prefix.

  const warnStop = [
    { pattern: /\bsudo\b/, desc: 'privilege escalation (sudo)' },
    { pattern: /\bgit\s+push\s+.*--force\b/, desc: 'force push' },
    { pattern: /\bgit\s+push\s+-f\b/, desc: 'force push (-f)' },
    { pattern: /\bgit\s+reset\s+--hard\b/, desc: 'hard reset (destructive)' },
    // git clean with -f anywhere in the flag cluster (-f, -fd, -fdx, etc.).
    // Allow letters before AND after the `f` so the cluster can be -fdx.
    { pattern: /\bgit\s+clean\s+(-[a-zA-Z]*f[a-zA-Z]*|--force)\b/, desc: 'git clean -f (deletes untracked files)' },
    // History-rewriting tools — easy to lose work irreversibly.
    { pattern: /\bgit\s+filter-repo\b/, desc: 'git filter-repo (rewrites history)' },
    { pattern: /\bgit\s+filter-branch\b/, desc: 'git filter-branch (rewrites history)' },
    { pattern: /\bgit\s+rebase\s+.*-i\b/, desc: 'interactive rebase (rewrites history)' },
    { pattern: /\bgit\s+checkout\s+--\s+\./, desc: 'discard all working changes' },
    { pattern: /\bgit\s+restore\s+--source/, desc: 'git restore --source (overwrite working tree)' },
    // chmod patterns: world-writable (777), group+other writable (066/077),
    // world-writable octals (xx6, xx7), and recursive chmod on user homes.
    { pattern: /\bchmod\s+(-R\s+)?[0-7]?[0-7]?[67]\b/, desc: 'permissive chmod (world-writable)' },
    { pattern: /\bchmod\s+(-R\s+)?\+[wx]\s+\/(etc|usr|bin|sbin|root)/, desc: 'making system paths writable/executable' },
    { pattern: /\bchown\s+(-R\s+)?[^:\s]+:?[^\s]*\s+\/(etc|usr|bin|sbin|root|var)/, desc: 'changing ownership of system paths' },
    { pattern: /\bkill\s+-9\b/, desc: 'force kill process' },
    { pattern: /\bkillall\b/, desc: 'kill all processes by name' },
    { pattern: /\bsystemctl\s+(stop|disable|mask)\b/, desc: 'stop/disable system service' },
    { pattern: /\breboot\b/, desc: 'system reboot' },
    { pattern: /\bshutdown\b/, desc: 'system shutdown' },
    // Direct shell-RC tampering — common persistence trick. Agent appending
    // to ~/.bashrc / ~/.profile lets it influence subsequent user shell sessions.
    { pattern: />>?\s*~\/(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\.config\/fish\/config\.fish)\b/, desc: 'shell startup file modification' },
    // Cron tampering — same persistence concern.
    { pattern: /\bcrontab\s+-/, desc: 'crontab modification' },
  ];

  for (const rule of warnStop) {
    if (rule.pattern.test(normalized)) {
      process.stderr.write(
        '[deny-destructive] STOPPED: ' + rule.desc + '\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'This needs human intent. Run it yourself:\n' +
        '  ! ' + cmd.substring(0, 300) + '\n'
      );
      process.exit(2);
    }
  }

  // ── PASS THROUGH ────────────────────────────────────────────────────
  process.stdout.write(data);
  process.exit(0);
});

process.stdin.on('error', () => {
  process.exit(0);
});
