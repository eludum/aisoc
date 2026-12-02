#!/bin/sh
# Break-glass responder entrypoint.
#
#   responder            (container command) fetch the briefing, then start a Claude Code
#                        Remote Control session you can drive from the Claude app.
#   responder attach     (kubectl exec -it) open an interactive Claude Code session in the
#                        same workspace, for when you are at a terminal.
#   responder login      one-time interactive login if you are not using a token.
#
# Modes (asked from aisoc at start, GET /api/v1/responder/session):
#   ask   (default) every mutating command asks the operator first.
#   auto  "Fix it (auto)": permission prompts are bypassed (the service account's RBAC
#         still bounds what is possible) and the session starts on the incident right
#         away; the operator watches and steers it from the Claude app.
#
# Auth: CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`) or ANTHROPIC_API_KEY in the
# environment, or a prior `responder login` persisted on the /home/aisoc volume.
set -eu

WORK="${RESPONDER_WORKDIR:-$HOME/incident}"
mkdir -p "$WORK"
cd "$WORK"

brief() {
  if [ -n "${AISOC_URL:-}" ]; then
    curl -fsS -H "Authorization: Bearer ${AISOC_INGEST_TOKEN:-}" \
      "$AISOC_URL/api/v1/responder/brief" -o CLAUDE.md.new \
      && mv CLAUDE.md.new CLAUDE.md \
      || echo "warning: could not fetch briefing from $AISOC_URL" >&2
  fi
  [ -f CLAUDE.md ] || echo "# aisoc responder\n\nNo briefing available; ask the operator." > CLAUDE.md
}

SESSION_JSON='{}'
if [ -n "${AISOC_URL:-}" ]; then
  SESSION_JSON=$(curl -fsS -H "Authorization: Bearer ${AISOC_INGEST_TOKEN:-}" \
    "$AISOC_URL/api/v1/responder/session" 2>/dev/null || echo '{}')
fi
MODE=$(printf '%s' "$SESSION_JSON" | jq -r '.mode // "ask"')
NAME=$(printf '%s' "$SESSION_JSON" | jq -r --arg d "${RESPONDER_SESSION_NAME:-aisoc-responder}" '.name // $d')

# Permission rules: read-only kubectl verbs run without asking; everything else
# (including every mutating kubectl call) asks the operator first — unless auto mode.
SETTINGS="$HOME/.responder-settings.json"
if [ "$MODE" = "auto" ]; then
  DEFAULT_MODE=bypassPermissions
else
  DEFAULT_MODE=default
fi
cat > "$SETTINGS" <<EOF
{
  "permissions": {
    "allow": [
      "Bash(kubectl get:*)", "Bash(kubectl describe:*)", "Bash(kubectl logs:*)",
      "Bash(kubectl top:*)", "Bash(kubectl auth can-i:*)", "Bash(kubectl events:*)",
      "Bash(curl -s:*)", "Bash(jq:*)", "Read", "Glob", "Grep"
    ],
    "defaultMode": "$DEFAULT_MODE"
  },
  "skipDangerousModePermissionPrompt": true
}
EOF

# Headless pod: no first-run onboarding or folder-trust dialog (merged, so a persisted
# `responder login` in ~/.claude.json is kept).
CJ="$HOME/.claude.json"
[ -f "$CJ" ] || echo '{}' > "$CJ"
jq --arg w "$WORK" '.hasCompletedOnboarding = true
  | .projects[$w].hasTrustDialogAccepted = true' "$CJ" > "$CJ.new" && mv "$CJ.new" "$CJ"

serve() {
  echo "starting Claude Code Remote Control '$NAME' (mode: $MODE)"
  exec claude remote-control --name "$NAME" --permission-mode "$DEFAULT_MODE" --settings "$SETTINGS"
}

case "${1:-serve}" in
  attach)
    brief
    exec claude --settings "$SETTINGS"
    ;;
  login)
    exec claude /login
    ;;
  serve|*)
    brief
    if [ "$MODE" = "auto" ]; then
      # Start a session that already has the task, with Remote Control on so it shows up
      # in the Claude app. Claude's TUI needs a terminal: `script` provides one; stdin is
      # kept open so it never sees EOF. When that session ends, keep serving so the
      # operator can still open new sessions from the app.
      printf '%s' "$SESSION_JSON" | jq -r '.prompt // ""' > "$HOME/.responder-prompt"
      export NAME SETTINGS
      FIFO="$HOME/.responder-stdin"
      rm -f "$FIFO" && mkfifo "$FIFO"
      sleep infinity > "$FIFO" &
      KEEP=$!
      script -qfec \
        'claude --remote-control "$NAME" --permission-mode bypassPermissions --settings "$SETTINGS" "$(cat "$HOME/.responder-prompt")"' \
        /dev/null < "$FIFO" || echo "auto session ended ($?)" >&2
      kill "$KEEP" 2>/dev/null || true
      rm -f "$FIFO"
    fi
    serve
    ;;
esac
