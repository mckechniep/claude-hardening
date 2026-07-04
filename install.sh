#!/bin/bash
set -euo pipefail

# Claude Code Hardening Kit — Installer
# Installs all security hooks into ~/.claude.

CLAUDE_DIR="${HOME}/.claude"
SCRIPTS_DIR="${CLAUDE_DIR}/scripts"
HOOKS_DIR="${SCRIPTS_DIR}/hooks"
LIB_DIR="${SCRIPTS_DIR}/lib"
SETTINGS="${CLAUDE_DIR}/settings.json"
ALLOWLIST="${CLAUDE_DIR}/network-allowlist.json"
FILE_POLICY="${CLAUDE_DIR}/file-access-policy.json"
MCP_POLICY="${CLAUDE_DIR}/mcp-policy.json"
CMD_ALLOWLIST="${CLAUDE_DIR}/command-allowlist.json"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

HOOK_NAMES=(sandbox-exec deny-destructive network-egress git-guard file-access secret-scan mcp-guard audit-log)
CLI_SCRIPTS=(test-domain allow-domain allow-command)

echo "Claude Code Hardening Kit"
echo "========================="
echo ""

# Check Node.js
if ! command -v node &> /dev/null; then
  echo "ERROR: Node.js is required but not installed."
  echo "Install it from https://nodejs.org (v18+)"
  exit 1
fi

NODE_VERSION=$(node -v | sed 's/v//' | cut -d. -f1)
if [ "$NODE_VERSION" -lt 18 ]; then
  echo "ERROR: Node.js 18+ required. Found: $(node -v)"
  exit 1
fi

# Check bwrap
BWRAP_AVAILABLE=false
if command -v bwrap &> /dev/null; then
  if bwrap --bind / / --dev /dev --proc /proc -- true 2>/dev/null; then
    BWRAP_AVAILABLE=true
    echo "bwrap detected — OS-level sandbox protection will be active."
  else
    echo "WARNING: bwrap found but not functional (user namespaces may be disabled)."
    echo "Sandbox hook will fall back to regex-based protection."
  fi
else
  echo "NOTE: bubblewrap (bwrap) not found."
  echo "  Install it for OS-level sandbox protection: sudo apt install bubblewrap"
  echo "  The sandbox hook will fall back to regex-based protection without it."
fi
echo ""

echo "[1/8] Creating directories..."
mkdir -p "$HOOKS_DIR" "$LIB_DIR"

echo "[2/8] Installing hook scripts..."
for hook in "${HOOK_NAMES[@]}"; do
  cp "$SCRIPT_DIR/hooks/${hook}.js" "$HOOKS_DIR/${hook}.js"
  echo "  -> $HOOKS_DIR/${hook}.js"
done

echo "[3/8] Installing operator CLI scripts..."
# Back up + overwrite. Operator customizations are recoverable via the
# timestamped .bak file. The shared lib has no backup since it's the
# canonical implementation — divergence would break the hook contract.
for script in "${CLI_SCRIPTS[@]}"; do
  src="$SCRIPT_DIR/scripts/${script}.js"
  dst="$SCRIPTS_DIR/${script}.js"
  if [ -f "$dst" ] && ! cmp -s "$src" "$dst"; then
    backup="${dst}.bak.$(date +%Y%m%d%H%M%S)"
    cp "$dst" "$backup"
    echo "  -> Existing $dst differs from kit version; backed up to $backup"
  fi
  cp "$src" "$dst"
  chmod +x "$dst"
  echo "  -> $dst"
done
cp "$SCRIPT_DIR/scripts/lib/domain-match.js" "$LIB_DIR/domain-match.js"
echo "  -> $LIB_DIR/domain-match.js"

echo ""
echo "  CLI usage (add these aliases to ~/.zshrc or ~/.bashrc):"
echo "    alias test-domain='node $SCRIPTS_DIR/test-domain.js'"
echo "    alias allow-domain='node $SCRIPTS_DIR/allow-domain.js'"
echo "    alias allow-command='node $SCRIPTS_DIR/allow-command.js'"
echo ""

echo "[4/8] Installing config files..."
if [ -f "$ALLOWLIST" ]; then
  echo "  -> $ALLOWLIST already exists — skipping (won't overwrite)"
else
  cp "$SCRIPT_DIR/network-allowlist.example.json" "$ALLOWLIST"
  echo "  -> $ALLOWLIST"
fi

if [ -f "$FILE_POLICY" ]; then
  echo "  -> $FILE_POLICY already exists — skipping (won't overwrite)"
else
  cat > "$FILE_POLICY" <<'EOF'
{
  "_comment": "File access policy for claude-hardening. See README for full options.",
  "sandboxMode": "standard",
  "sandboxUnshareNet": false,
  "blockedDirs": [],
  "blockedFiles": [],
  "blockedAbsolute": [],
  "allowedPaths": [],
  "writablePaths": ["/tmp"]
}
EOF
  echo "  -> $FILE_POLICY"
fi

if [ -f "$MCP_POLICY" ]; then
  echo "  -> $MCP_POLICY already exists — skipping (won't overwrite)"
else
  cp "$SCRIPT_DIR/mcp-policy.example.json" "$MCP_POLICY"
  echo "  -> $MCP_POLICY"
fi

if [ -f "$CMD_ALLOWLIST" ]; then
  echo "  -> $CMD_ALLOWLIST already exists — skipping (won't overwrite)"
else
  cp "$SCRIPT_DIR/command-allowlist.example.json" "$CMD_ALLOWLIST"
  echo "  -> $CMD_ALLOWLIST"
fi

echo "[5/8] Configuring settings.json..."
if [ ! -f "$SETTINGS" ]; then
  # No settings.json — create one with all hooks
  sed "s|CLAUDE_DIR|${CLAUDE_DIR}|g" "$SCRIPT_DIR/settings.example.json" > "$SETTINGS"
  echo "  -> Created $SETTINGS with all security hooks"
else
  # settings.json exists — check which hardening hook IDs are already present
  # and offer to merge in any that are missing. Idempotent: re-running after
  # an upgrade picks up newly-added hooks like mcp-guard without duplicating
  # anything.
  EXPECTED_IDS="pre:bash:sandbox-exec pre:bash:deny-destructive pre:bash:network-egress pre:bash:git-guard pre:file:file-access pre:file:secret-scan pre:mcp:mcp-guard post:all:audit-log"
  MISSING_IDS=""
  for id in $EXPECTED_IDS; do
    if ! grep -q "\"id\": \"${id}\"" "$SETTINGS" 2>/dev/null; then
      MISSING_IDS="${MISSING_IDS}${id} "
    fi
  done

  if [ -z "$MISSING_IDS" ]; then
    echo "  -> All hardening hooks already present in $SETTINGS — skipping"
  else
    echo ""
    if grep -q "deny-destructive\|sandbox-exec" "$SETTINGS" 2>/dev/null; then
      echo "  Existing $SETTINGS has some hardening hooks but is missing:"
    else
      echo "  Found existing $SETTINGS without hardening hooks."
    fi
    for id in $MISSING_IDS; do echo "    - $id"; done
    echo ""
    read -rp "  Merge missing hooks into settings.json? [y/N] " merge_answer
    if [[ "$merge_answer" =~ ^[Yy]$ ]]; then
      # Back up before touching anything
      backup="${SETTINGS}.backup.$(date +%Y%m%d%H%M%S)"
      cp "$SETTINGS" "$backup"
      echo "  -> Backed up to $backup"

      # Merge using node — deduplicates by hook id AND by the underlying
      # hardening script filename. The script-name check catches the legacy
      # case where prior versions installed entries without `id` fields, so
      # re-running this installer doesn't create duplicate entries pointing
      # at the same hook script.
      # Paths passed via process.argv to avoid shell interpolation issues
      EXAMPLE=$(sed "s|CLAUDE_DIR|${CLAUDE_DIR}|g" "$SCRIPT_DIR/settings.example.json")
      node -e "
        const fs = require('fs');
        const settingsPath = process.argv[1];
        const existing = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
        const incoming = JSON.parse(process.argv[2]);

        if (!existing.hooks) existing.hooks = {};
        if (!existing.hooks.PreToolUse) existing.hooks.PreToolUse = [];
        if (!existing.hooks.PostToolUse) existing.hooks.PostToolUse = [];

        function scriptNames(entry) {
          const names = new Set();
          for (const h of (entry.hooks || [])) {
            const cmd = h.command || '';
            const m = cmd.match(/scripts\/hooks\/([a-z0-9-]+)\.js/g) || [];
            for (const hit of m) names.add(hit);
          }
          return names;
        }

        const existingIds = new Set();
        const existingScripts = new Set();
        for (const phase of ['PreToolUse', 'PostToolUse']) {
          for (const entry of existing.hooks[phase]) {
            if (entry.id) existingIds.add(entry.id);
            for (const s of scriptNames(entry)) existingScripts.add(s);
          }
        }

        let added = 0;
        for (const phase of ['PreToolUse', 'PostToolUse']) {
          for (const hook of (incoming.hooks[phase] || [])) {
            if (existingIds.has(hook.id)) continue;
            const scripts = scriptNames(hook);
            let overlap = false;
            for (const s of scripts) if (existingScripts.has(s)) { overlap = true; break; }
            if (overlap) continue;
            existing.hooks[phase].push(hook);
            existingIds.add(hook.id);
            for (const s of scripts) existingScripts.add(s);
            added++;
          }
        }

        fs.writeFileSync(settingsPath, JSON.stringify(existing, null, 2) + '\n');
        console.log('  -> Merged ' + added + ' hook(s) into ' + settingsPath);
      " "$SETTINGS" "$EXAMPLE"
    else
      echo ""
      echo "  Skipped. To add hooks manually, see settings.example.json or profiles/."
      echo "  You can re-run the installer later to merge."
    fi
  fi
fi

echo "[6/8] CLAUDE.md template..."
# Offer to copy the behavioral template — never overwrite an existing CLAUDE.md
if [ -n "${PROJECT_DIR:-}" ] && [ -d "$PROJECT_DIR" ]; then
  target="$PROJECT_DIR/CLAUDE.md"
elif git rev-parse --show-toplevel &>/dev/null; then
  target="$(git rev-parse --show-toplevel)/CLAUDE.md"
else
  target=""
fi

if [ -n "$target" ]; then
  if [ -f "$target" ]; then
    echo "  -> $target already exists — skipping (won't overwrite)"
  else
    read -rp "  Copy hardening CLAUDE.md template to $target? [y/N] " claude_answer
    if [[ "$claude_answer" =~ ^[Yy]$ ]]; then
      cp "$SCRIPT_DIR/templates/CLAUDE.md" "$target"
      echo "  -> Copied to $target"
    else
      echo "  -> Skipped. Template available at templates/CLAUDE.md"
    fi
  fi
else
  echo "  -> No project directory detected. Template available at templates/CLAUDE.md"
  echo "     Copy it manually: cp templates/CLAUDE.md /path/to/your/project/CLAUDE.md"
fi

echo "[7/8] Verifying hook scripts..."
all_ok=true
for hook in "${HOOK_NAMES[@]}"; do
  if node --check "$HOOKS_DIR/${hook}.js" 2>/dev/null; then
    echo "  -> ${hook}.js OK"
  else
    echo "  -> ${hook}.js SYNTAX ERROR"
    all_ok=false
  fi
done

if [ "$all_ok" = false ]; then
  echo ""
  echo "ERROR: One or more hooks have syntax errors. Check Node.js version."
  exit 1
fi

echo "[8/8] Sandbox status..."
if [ "$BWRAP_AVAILABLE" = true ]; then
  echo "  -> bwrap sandbox: ACTIVE"
  echo "  -> Sandbox mode: standard (configure in $FILE_POLICY)"
  echo "  -> Change to strict mode for read-only filesystem protection"
else
  echo "  -> bwrap sandbox: INACTIVE (install bubblewrap to enable)"
  echo "  -> Regex-based file-access protection is still active"
fi

echo ""
echo "Done. Installed:"
echo "  Hooks:      $HOOKS_DIR/"
echo "  Allowlist:  $ALLOWLIST"
echo "  File policy: $FILE_POLICY"
echo "  MCP policy: $MCP_POLICY"
echo "  Settings:   $SETTINGS"
echo ""
echo "Quick customization:"
echo "  Network domains  — edit $ALLOWLIST"
echo "  Protected files  — edit $FILE_POLICY"
echo "  Permission level — see profiles/ for strict/standard/readonly presets"
echo ""
echo "Verify the install:"
echo "  npm test   (from the repo root)"
echo ""
echo "To verify in a live Claude Code session:"
echo "  sudo ls                    (blocked by deny-destructive)"
echo "  curl https://example.com   (blocked by network-egress)"
echo "  cat ~/.env                 (blocked by file-access)"
