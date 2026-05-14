# Security Policy

## Reporting a vulnerability

If you find a way to bypass any of the defenses claude-hardening provides
(see [THREAT_MODEL.md](THREAT_MODEL.md) for the explicit coverage list),
please report it privately rather than opening a public issue. Public
disclosure of a working bypass before the kit is patched gives an adversary
a usable attack window against everyone running it.

**Preferred channel:** open a private security advisory via GitHub at
<https://github.com/mckechniep/claude-hardening/security/advisories/new>.

**Alternative:** email mckechniep@gmail.com with `[claude-hardening security]`
in the subject. Encrypt with PGP if you have the key; otherwise a plaintext
description with reproduction steps is fine.

## What to include

- The defense layer you bypassed (`deny-destructive`, `network-egress`,
  `sandbox-exec`, `file-access`, `secret-scan`, `mcp-guard`, `audit-log`).
- A minimal reproduction: the input that should have been blocked, the
  observed result, and the expected result.
- Relevant configuration: `~/.claude/file-access-policy.json`,
  `~/.claude/network-allowlist.json`, `~/.claude/mcp-policy.json` if any
  customization mattered.
- bwrap version (`bwrap --version`) if the bypass involved the sandbox.
- Whether the bypass is theoretical or you have a working PoC.

## Response timeline

- Acknowledgement within 7 days.
- Initial assessment within 14 days.
- Fix and coordinated disclosure within 60 days for verifiable bypasses.
  Critical issues (universal escape from sandbox; credential exfil through
  an unmodified default install) get faster turnaround.

## What counts as in-scope

In scope:
- Any way for an agent's tool call to perform a blocked action despite the
  configured policy.
- Any path to corrupt `~/.claude/scripts/hooks/`, `~/.claude/*.json`,
  or `~/.claude/audit.log` through a tool call.
- Any way to silently drain bytes to an off-allowlist destination.
- Failure modes in `audit-log` that produce a chain that
  `scripts/verify-audit.js` mis-classifies.

Out of scope:
- Architectural limits documented in [THREAT_MODEL.md](THREAT_MODEL.md)
  (these are scope decisions, not bugs).
- Operator misconfiguration that disables a hook or allowlists the world.
- Bypasses that require root on the host or local physical access.
- Kernel CVEs in bwrap / namespaces (report upstream to the kernel / bwrap
  project; this kit relies on those primitives being sound).
- Issues in third-party MCP servers or in Claude Code itself (report
  upstream).

## Recognition

If you'd like credit in the changelog or a release note, mention it in the
report. Anonymous reports are also welcome.
