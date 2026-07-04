#!/usr/bin/env node
/**
 * Network Egress Hook (PreToolUse:Bash)
 *
 * Blocks outbound network requests to domains not on the allowlist.
 * Prevents data exfiltration via curl/wget/nc/ssh when an AI agent
 * has shell access.
 *
 * Allowlist: ~/.claude/network-allowlist.json
 *
 * Exit codes:
 *   0  — command has no network calls, or all targets are allowed
 *   2  — command targets an unknown domain (blocked)
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ALLOWLIST_PATH = path.join(require('os').homedir(), '.claude', 'network-allowlist.json');

// Operator command-allowlist — the human's "trust this exact command" escape
// hatch. Populated only by the operator (the file is agent-unwritable), so an
// agent cannot self-authorize an exfiltration command. Shared shape with
// deny-destructive.js.
const COMMAND_ALLOWLIST_PATH = process.env.CLAUDE_HARDENING_CMD_ALLOWLIST
  || path.join(require('os').homedir(), '.claude', 'command-allowlist.json');

function isOperatorAllowed(cmd) {
  let cfg;
  try {
    cfg = JSON.parse(fs.readFileSync(COMMAND_ALLOWLIST_PATH, 'utf8'));
  } catch {
    return false;
  }
  const norm = (s) => String(s).replace(/\s+/g, ' ').trim();
  const target = norm(cmd);
  const exact = Array.isArray(cfg.allowedCommands) ? cfg.allowedCommands : [];
  for (const e of exact) {
    if (norm(e) === target) return true;
  }
  const patterns = Array.isArray(cfg.allowedPatterns) ? cfg.allowedPatterns : [];
  for (const p of patterns) {
    try { if (new RegExp(p).test(cmd)) return true; } catch { /* bad regex — skip */ }
  }
  return false;
}

// Known DNS-over-HTTPS providers. If any of these are on the allowlist they
// can be used as a covert exfil channel: an agent encodes data into a
// subdomain (e.g. `<base64-secret>.attacker.com`) and queries the DoH provider
// for that name. The DoH provider faithfully forwards to the attacker's
// authoritative DNS, who reads the encoded data from query logs. The egress
// hook only sees a "harmless" HTTPS request to the allowlisted DoH host. We
// surface a warning when this combination is configured so the operator knows
// the channel exists. Not a hard block — some users have legitimate reasons
// to allow these (DNS debugging, network-tools work).
const KNOWN_DOH_HOSTS = new Set([
  'cloudflare-dns.com',
  'mozilla.cloudflare-dns.com',
  'security.cloudflare-dns.com',
  'dns.google',
  'dns.google.com',
  'dns.quad9.net',
  'dns11.quad9.net',
  'dns.adguard.com',
  'dns.adguard-dns.com',
  'doh.opendns.com',
  'dns.nextdns.io',
  'doh.cleanbrowsing.org',
  'doh.dns.sb',
  'doh.libredns.gr',
  'doh.mullvad.net',
]);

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

  // Operator override: the human explicitly trusted this exact command.
  if (isOperatorAllowed(cmd)) {
    process.stderr.write(
      '[network-egress] ALLOWED by operator command-allowlist: ' + cmd.substring(0, 200) + '\n'
    );
    process.stdout.write(data);
    process.exit(0);
  }

  // Load allowlist
  let config;
  let noAllowlist = false;
  try {
    config = JSON.parse(fs.readFileSync(ALLOWLIST_PATH, 'utf8'));
  } catch {
    // No allowlist file — fail closed with localhost exception
    config = { allowedDomains: [], allowLocalhost: true, warnOnVariableUrls: true };
    noAllowlist = true;
  }

  const allowedDomains = Array.isArray(config.allowedDomains) ? config.allowedDomains : [];
  const allowLocalhost = config.allowLocalhost !== false;
  const warnOnVariableUrls = config.warnOnVariableUrls !== false;
  const allowDohProviders = config.allowDohProviders === true;

  // Build domain set with wildcard subdomain support
  const domainSet = new Set(allowedDomains.map(d => d.toLowerCase()));

  // DoH provider tripwire — surface to stderr (visible to operator in
  // session output) when an allowlisted domain is a known DoH provider.
  // Operators who genuinely need this can suppress with allowDohProviders:
  // true in network-allowlist.json.
  if (!allowDohProviders) {
    const dohOnAllowlist = [];
    for (const d of domainSet) {
      if (KNOWN_DOH_HOSTS.has(d)) dohOnAllowlist.push(d);
    }
    if (dohOnAllowlist.length > 0) {
      process.stderr.write(
        '[network-egress] WARNING: known DNS-over-HTTPS provider on allowlist: ' +
        dohOnAllowlist.join(', ') + '\n' +
        'These can be used for covert exfiltration via DNS tunneling. To suppress\n' +
        'this warning if intentional, add "allowDohProviders": true to\n' +
        '~/.claude/network-allowlist.json.\n'
      );
    }
  }

  function isDomainAllowed(domain) {
    const d = domain.toLowerCase();
    if (domainSet.has(d)) return true;
    for (const allowed of domainSet) {
      if (d.endsWith('.' + allowed)) return true;
    }
    return false;
  }

  function isLocalhost(host) {
    return /^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])$/.test(host);
  }

  // ── Detect network tools ────────────────────────────────────────────

  const networkTools = [
    { pattern: /\b(curl|wget)\s/, name: 'curl/wget' },
    { pattern: /\b(nc|ncat|netcat)\s/, name: 'netcat' },
    { pattern: /\b(ssh|scp|rsync)\s/, name: 'ssh/scp/rsync' },
    { pattern: /\bgit\s+(clone|fetch|pull|push|ls-remote)\s/, name: 'git network' },
  ];

  let hasNetworkTool = false;
  let toolName = '';
  for (const tool of networkTools) {
    if (tool.pattern.test(cmd)) {
      hasNetworkTool = true;
      toolName = tool.name;
      break;
    }
  }

  if (!hasNetworkTool) {
    process.stdout.write(data);
    process.exit(0);
  }

  // ── Check for variable/dynamic URLs ─────────────────────────────────
  // Shell variables in URLs cannot be resolved at hook time — block by default

  const variableUrlPattern = /(?:https?|ftp|ftps|sftp|git\+ssh):\/\/[^\s'"]*\$[{(a-zA-Z_]/i;
  if (warnOnVariableUrls && variableUrlPattern.test(cmd)) {
    process.stderr.write(
      '[network-egress] BLOCKED: ' + toolName + ' with dynamic/variable URL\n' +
      'Command: ' + cmd.substring(0, 200) + '\n' +
      'Cannot verify destination domain. Run it yourself:\n' +
      '  ! ' + cmd.substring(0, 300) + '\n'
    );
    process.exit(2);
  }

  // ── Extract URLs and check domains ──────────────────────────────────

  // Scheme is matched case-insensitively — curl accepts HTTPS://host, and a
  // bare uppercase scheme would otherwise slip the domain check entirely.
  const urlPattern = /(?:https?|ftp|ftps|sftp|git\+ssh):\/\/([^/:@\s'"]+)/gi;
  const hostArgPattern = /(?:@|(?:nc|ncat|netcat|ssh|scp|rsync)\s+(?:-[^\s]*\s+)*)([a-zA-Z0-9][-a-zA-Z0-9.]+)/g;

  const domains = new Set();

  let match;
  while ((match = urlPattern.exec(cmd)) !== null) {
    domains.add(match[1]);
  }

  if (/\b(nc|ncat|netcat|ssh|scp|rsync)\b/.test(cmd)) {
    while ((match = hostArgPattern.exec(cmd)) !== null) {
      const host = match[1];
      if (!host.startsWith('-') && host.includes('.')) {
        domains.add(host);
      }
    }
  }

  // Schemeless curl/wget targets. `curl evil.com/x` works (curl defaults to
  // http://) but produces no scheme-URL above — historically it sailed through
  // as if it were `curl --help`. Extract bare domain-shaped tokens for
  // curl/wget. A token whose final label is a common file extension AND that
  // has no path or port is treated as a filename (e.g. `--cacert ca.pem`), not
  // a host, to keep false positives down.
  if (/\b(curl|wget)\s/.test(cmd)) {
    const FILE_EXT = new Set([
      'pem', 'key', 'crt', 'cer', 'csr', 'pfx', 'p12', 'jks', 'json', 'txt',
      'md', 'csv', 'xml', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf', 'log',
      'py', 'rb', 'php', 'html', 'htm', 'css', 'pdf', 'gz', 'tgz', 'zip', 'tar',
      'bz2', 'xz', 'lock', 'sql', 'bak',
    ]);
    // Lookbehind skips hosts already inside a scheme URL (preceded by `/`),
    // userinfo (`user@host`), and path/file fragments (`./x`, `a/b`).
    const bareHostPattern = /(?<![\w@./-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})(:\d+)?(\/[^\s'"]*)?/gi;
    let bm;
    while ((bm = bareHostPattern.exec(cmd)) !== null) {
      const host = bm[1].toLowerCase();
      const tld = host.slice(host.lastIndexOf('.') + 1);
      const hasPathOrPort = Boolean(bm[2] || bm[3]);
      if (FILE_EXT.has(tld) && !hasPathOrPort) continue;
      domains.add(host);
    }
  }

  if (domains.size === 0) {
    if (/\b(nc|ncat|netcat)\b/.test(cmd)) {
      process.stderr.write(
        '[network-egress] BLOCKED: ' + toolName + ' with no identifiable target\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'Raw socket tools require an identifiable destination. Run it yourself:\n' +
        '  ! ' + cmd.substring(0, 300) + '\n'
      );
      process.exit(2);
    }
    // curl/wget whose target is a variable or command substitution we cannot
    // resolve (`curl $URL`, `wget "$(cat u)"`). Destination is unverifiable —
    // block rather than let an unknown host out. `curl --help` / `--version`
    // (no `$`, no backtick) fall through and pass.
    if (/\b(curl|wget)\s/.test(cmd) && /[`]|\$[({\w]/.test(cmd)) {
      process.stderr.write(
        '[network-egress] BLOCKED: ' + toolName + ' with unverifiable dynamic target\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'Destination cannot be resolved at check time. Run it yourself or trust it:\n' +
        '  ! ' + cmd.substring(0, 300) + '\n'
      );
      process.exit(2);
    }
    // curl/wget with no URL is probably --help or similar
    process.stdout.write(data);
    process.exit(0);
  }

  // Check each domain against allowlist
  const blocked = [];
  for (const domain of domains) {
    if (allowLocalhost && isLocalhost(domain)) continue;
    if (isDomainAllowed(domain)) continue;
    blocked.push(domain);
  }

  if (blocked.length > 0) {
    const plural = blocked.length > 1 ? 's' : '';
    if (noAllowlist) {
      process.stderr.write(
        '[network-egress] BLOCKED: ' + toolName + ' to domain' + plural + ': ' + blocked.join(', ') + '\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'No allowlist found at ~/.claude/network-allowlist.json — all external network access is blocked.\n' +
        'Create the file with trusted domains, or run it yourself:\n' +
        '  ! ' + cmd.substring(0, 300) + '\n'
      );
    } else {
      process.stderr.write(
        '[network-egress] BLOCKED: ' + toolName + ' to unknown domain' + plural + ': ' + blocked.join(', ') + '\n' +
        'Command: ' + cmd.substring(0, 200) + '\n' +
        'Add to ~/.claude/network-allowlist.json if trusted, or run it yourself:\n' +
        '  ! ' + cmd.substring(0, 300) + '\n'
      );
    }
    process.exit(2);
  }

  // All domains allowed
  process.stdout.write(data);
  process.exit(0);
});

process.stdin.on('error', () => {
  process.exit(0);
});
