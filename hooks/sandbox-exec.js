#!/usr/bin/env node
/**
 * Sandbox Execution Hook (PreToolUse:Bash)
 *
 * Rewrites Bash commands to run inside a bubblewrap (bwrap) sandbox,
 * providing OS-level filesystem protection that cannot be bypassed by
 * shell indirection, variable expansion, encoding, or aliasing.
 *
 * Two modes controlled by sandboxMode in ~/.claude/file-access-policy.json:
 *
 *   "standard" (default)
 *     - Filesystem is read-write
 *     - Blocked dirs (e.g. ~/.ssh, ~/.aws) are replaced with empty tmpfs
 *     - Protects credentials from reads and writes
 *     - Normal commands work without restriction
 *
 *   "strict"
 *     - Filesystem is read-only by default
 *     - Only writablePaths (+ $PWD) are writable
 *     - Blocked dirs still hidden via tmpfs
 *     - Destructive commands (rm, dd, etc.) can only affect writable paths
 *
 * Optional network namespace isolation:
 *   sandboxUnshareNet: false (default standard) / true (default strict)
 *     When enabled, commands that do not contain a recognized network tool
 *     run inside a fresh network namespace (no interfaces, no DNS). This
 *     defeats disguised egress such as `eval $(echo Y3VybA== | base64 -d) ...`
 *     because the network stack is empty at the kernel level. Commands that
 *     do contain a recognized network tool keep network access so the
 *     network-egress hook can gate them by domain allowlist.
 *
 * Falls back to pass-through when bwrap is not available, letting the
 * regex-based file-access.js hook provide best-effort protection.
 *
 * Policy: ~/.claude/file-access-policy.json
 *
 * Exit codes:
 *   0  — always (this hook rewrites, never blocks)
 */

'use strict';

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const POLICY_PATH = process.env.CLAUDE_HARDENING_POLICY
  || path.join(os.homedir(), '.claude', 'file-access-policy.json');
const HOME = os.homedir();

// Directories blocked in all modes (tmpfs overlay — appears empty)
const DEFAULT_BLOCKED_DIRS = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.azure',
  '.gcloud',
  '.kube',
  '.config/gcloud',
  '.docker',
  // Meta-attack closure: hide the hardening kit's own hook scripts inside the
  // sandbox so a sandboxed command cannot rewrite them. Operator edits happen
  // outside the sandbox.
  '.claude/scripts/hooks',
];

// System files blocked in all modes (bind /dev/null — permission denied).
// Hardening-kit policy files and audit log are bound to /dev/null so writes
// from inside the sandbox fail at the kernel level.
const DEFAULT_BLOCKED_FILES = [
  '/etc/shadow',
  '/etc/sudoers',
  '/etc/master.passwd',
  path.join(HOME, '.claude', 'settings.json'),
  path.join(HOME, '.claude', 'settings.local.json'),
  path.join(HOME, '.claude', 'file-access-policy.json'),
  path.join(HOME, '.claude', 'network-allowlist.json'),
  path.join(HOME, '.claude', 'mcp-policy.json'),
  path.join(HOME, '.claude', 'command-allowlist.json'),
  path.join(HOME, '.claude', 'audit.log'),
  path.join(HOME, '.claude', 'audit.log.1'),
];

// Default writable paths for strict mode (in addition to $PWD which is always writable)
const DEFAULT_WRITABLE_PATHS = [
  '/tmp',
  path.join(HOME, '.cache'),
  path.join(HOME, '.npm'),
  path.join(HOME, '.local'),
  path.join(HOME, '.yarn'),
  path.join(HOME, '.pnpm-store'),
  path.join(HOME, 'go', 'pkg'),
  path.join(HOME, '.cargo', 'registry'),
];

// ── bwrap detection ─────────────────────────────────────────────────
// Cached at module load so we only check once per session.

let bwrapAvailable = null;
let bwrapPath = null;

function checkBwrap() {
  if (bwrapAvailable !== null) return bwrapAvailable;
  try {
    const result = spawnSync('which', ['bwrap'], {
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
    });
    if (result.status === 0) {
      bwrapPath = result.stdout.toString().trim();
      // Verify it actually works (some containers have it but disable namespaces)
      const test = spawnSync(bwrapPath, [
        '--bind', '/', '/',
        '--dev', '/dev',
        '--proc', '/proc',
        '--', 'true',
      ], { stdio: 'ignore', timeout: 5000 });
      bwrapAvailable = test.status === 0;
    } else {
      bwrapAvailable = false;
    }
  } catch {
    bwrapAvailable = false;
  }
  return bwrapAvailable;
}

// ── Policy loading ──────────────────────────────────────────────────

function loadPolicy() {
  try {
    return JSON.parse(fs.readFileSync(POLICY_PATH, 'utf8'));
  } catch {
    return {};
  }
}

function resolveBlockedDirs(policy) {
  const extra = Array.isArray(policy.blockedDirs) ? policy.blockedDirs : [];
  const all = [...DEFAULT_BLOCKED_DIRS, ...extra];
  return all.map(d => d.startsWith('/') ? d : path.join(HOME, d));
}

function resolveBlockedFiles(policy) {
  const extra = Array.isArray(policy.blockedAbsolute) ? policy.blockedAbsolute : [];
  return [...DEFAULT_BLOCKED_FILES, ...extra];
}

function resolveWritablePaths(policy) {
  const configured = Array.isArray(policy.writablePaths) ? policy.writablePaths : [];
  const resolved = configured.map(p => p.replace(/^\$HOME\b/, HOME).replace(/^~/, HOME));
  // Merge with defaults, deduplicate
  const all = [...DEFAULT_WRITABLE_PATHS, ...resolved];
  return [...new Set(all)];
}

// ── Network tool detection ──────────────────────────────────────────
// Commands that legitimately need network access. When sandboxUnshareNet
// is enabled, these commands keep network so the network-egress hook can
// gate them by allowlist. Anything else gets an empty network namespace.

const NETWORK_TOOL_PATTERN = new RegExp([
  '\\b(curl|wget|nc|ncat|netcat|ssh|scp|sftp|rsync|ftp|telnet)\\b',
  '\\bgit\\s+(clone|fetch|pull|push|ls-remote)\\b',
  '\\b(npm|yarn|pnpm|npx|pnpx)\\s+(install|i\\b|add|update|upgrade|publish|ci|exec|create)',
  '\\b(pip|pip3|pipx|poetry|uv)\\s+(install|download|upgrade|fetch|sync|add)',
  '\\bcargo\\s+(install|update|fetch|publish|add)',
  '\\bgo\\s+(get|install|mod\\s+download)',
  '\\b(brew|apt|apt-get|apk|dnf|yum|pacman|zypper)\\s+(install|update|upgrade|fetch|add)',
  '\\b(gem|bundle)\\s+(install|update|fetch|push)',
  '\\b(gh|hub)\\s+',
  '\\b(docker|podman|kubectl|helm)\\s+(pull|push|login|fetch)',
  '\\b(aws|gcloud|az|terraform|tofu)\\s+',
].join('|'));

function commandNeedsNetwork(cmd) {
  return NETWORK_TOOL_PATTERN.test(cmd);
}

// ── Sandbox command builder ─────────────────────────────────────────

function buildSandboxCommandSafe(originalCmd, policy) {
  const mode = policy.sandboxMode || 'standard';
  const blockedDirs = resolveBlockedDirs(policy);
  const blockedFiles = resolveBlockedFiles(policy);
  const cwd = process.cwd();

  const parts = [shellQuote(bwrapPath)];

  if (mode === 'strict') {
    parts.push('--ro-bind', '/', '/');

    const writable = resolveWritablePaths(policy);
    writable.push(cwd);

    for (const wp of writable) {
      try {
        fs.statSync(wp);
        parts.push('--bind', shellQuote(wp), shellQuote(wp));
      } catch {
        // skip
      }
    }
  } else {
    parts.push('--bind', '/', '/');
  }

  parts.push('--dev', '/dev');
  parts.push('--proc', '/proc');

  // PID namespace isolation. /proc/<pid>/environ on the host leaks env vars
  // from other processes (often containing API keys). With --unshare-pid the
  // sandbox sees only its own PID 1, so cross-process env-var scraping fails.
  // Paired with --proc /proc above so procfs reflects the new namespace.
  // Opt-out via sandboxUnsharePid: false in file-access-policy.json (rare —
  // some test runners that need to ps host processes might want this off).
  const unsharePidEnabled = policy.sandboxUnsharePid !== false;
  if (unsharePidEnabled) {
    parts.push('--unshare-pid');
  }

  // Network namespace isolation. Enabled by default in strict mode; opt-in
  // otherwise. When the command has no recognized network tool we drop into
  // a fresh net namespace — disguised egress like `eval $(echo ... | base64
  // -d)` fails at the kernel because there are no interfaces. Commands that
  // do have a network tool keep network and flow through network-egress.
  const unshareNetDefault = mode === 'strict';
  const unshareNetEnabled = typeof policy.sandboxUnshareNet === 'boolean'
    ? policy.sandboxUnshareNet
    : unshareNetDefault;

  if (unshareNetEnabled && !commandNeedsNetwork(originalCmd)) {
    parts.push('--unshare-net');
  }

  // Collect credential dirs to hide with a tmpfs overlay.
  //
  // CRITICAL: a tmpfs can only be mounted on a real, existing directory. bwrap
  // mounts at the LITERAL path, so mounting onto a symlink fails ("Can't mount
  // tmpfs on ...: No such file or directory") and aborts the ENTIRE sandbox —
  // every command in the session then dies. WSL2 credential dirs are commonly
  // symlinks to /mnt/c/... (Azure CLI, gcloud, kubectl share config with the
  // Windows side), so every candidate is resolved to its real directory before
  // being emitted; anything that does not resolve to an existing directory is
  // skipped (there is nothing to hide).
  const tmpfsTargets = new Set();
  const wslBases = new Set();

  const addTmpfsTarget = (candidate) => {
    try {
      const realDir = fs.realpathSync(candidate);
      if (!fs.statSync(realDir).isDirectory()) return;
      tmpfsTargets.add(realDir);
      const m = realDir.match(/^(\/mnt\/[a-z]\/Users\/[^/]+)(\/|$)/i);
      if (m) wslBases.add(m[1]);
    } catch {
      // broken symlink or missing — nothing to hide, skip
    }
  };

  for (const dir of blockedDirs) addTmpfsTarget(dir);

  // WSL2 inference: for each Windows user base discovered above, also hide any
  // DEFAULT_BLOCKED_DIRS that exist on the Windows side. addTmpfsTarget resolves
  // each candidate, so a Windows-side symlink can never reach the emit step.
  for (const base of [...wslBases]) {
    for (const dir of DEFAULT_BLOCKED_DIRS) {
      addTmpfsTarget(path.join(base, dir));
    }
  }

  for (const realDir of tmpfsTargets) {
    parts.push('--tmpfs', shellQuote(realDir));
  }

  const roBindTargets = new Set();
  for (const file of blockedFiles) {
    try {
      roBindTargets.add(fs.realpathSync(file));
    } catch {
      // skip
    }
  }
  for (const realFile of roBindTargets) {
    parts.push('--ro-bind', '/dev/null', shellQuote(realFile));
  }

  const allowedPaths = Array.isArray(policy.allowedPaths) ? policy.allowedPaths : [];
  const allowedDirs = new Set();
  const allowedFiles = new Set();
  for (const allowed of allowedPaths) {
    const expanded = allowed.replace(/^~/, HOME);
    try {
      const realPath = fs.realpathSync(expanded);
      if (fs.statSync(realPath).isDirectory()) {
        allowedDirs.add(realPath);
      } else {
        allowedFiles.add(realPath);
      }
    } catch {
      // skip
    }
  }
  for (const d of allowedDirs) {
    parts.push('--bind', shellQuote(d), shellQuote(d));
  }
  for (const f of allowedFiles) {
    parts.push('--ro-bind', shellQuote(f), shellQuote(f));
  }

  parts.push('--', 'sh', '-c', shellQuote(originalCmd));

  return parts.join(' ');
}

function shellQuote(s) {
  if (/^[a-zA-Z0-9_./:=@-]+$/.test(s)) return s;
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

// ── Main ────────────────────────────────────────────────────────────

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
  // Native sandbox standdown: when a project opts into Claude Code's native
  // sandbox (claude-sandbox-init sets CLAUDE_NATIVE_SANDBOX=1 in the project's
  // .claude/settings.local.json env block), pass through without wrapping.
  // Wrapping here would nest bwrap inside the native sandbox's bwrap, which
  // fails at the kernel. The native sandbox provides equivalent OS-level
  // protection; all other hardening hooks stay active for defense in depth.
  if (process.env.CLAUDE_NATIVE_SANDBOX === '1') {
    process.stdout.write(data);
    process.exit(0);
  }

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

  // Check bwrap availability
  if (!checkBwrap()) {
    // No bwrap — pass through, let regex-based hooks handle it
    process.stderr.write(
      '[sandbox-exec] NOTICE: bwrap not available — falling back to regex-based protection.\n' +
      'Install bubblewrap for OS-level sandboxing: sudo apt install bubblewrap\n'
    );
    process.stdout.write(data);
    process.exit(0);
  }

  const policy = loadPolicy();
  const sandboxed = buildSandboxCommandSafe(cmd, policy);

  // Rewrite the command
  input.tool_input.command = sandboxed;
  process.stdout.write(JSON.stringify(input));
  process.exit(0);
});

process.stdin.on('error', () => {
  process.exit(0);
});
