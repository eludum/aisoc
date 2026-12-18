#!/bin/sh
# Break-glass responder entrypoint.
#
#   responder            (container command) fetch the briefing, then start a Claude Code
#                        Remote Control session you can drive from the Claude app.
#   responder attach     (kubectl exec -it) open an interactive Claude Code session in the
#                        same workspace, for when you are at a terminal.
#   responder login      one-time interactive claude.ai login, required for Remote Control.
#
# Modes (asked from aisoc at start, GET /api/v1/responder/session):
#   ask   (default) every mutating command asks the operator first.
#   auto  "Fix it (auto)": permission prompts are bypassed (the service account's RBAC
#         still bounds what is possible) and the session starts on the incident right
#         away; the operator watches and steers it from the Claude app.
#
# Auth: Remote Control only accepts a full claude.ai login, so run `responder login` once;
# it persists on the /home/aisoc volume and wins over any token in the environment.
# CLAUDE_CODE_OAUTH_TOKEN (`claude setup-token`) and ANTHROPIC_API_KEY are inference-only:
# enough for `attach`, not for the Claude app.
set -eu

WORK="${RESPONDER_WORKDIR:-$HOME/incident}"
mkdir -p "$WORK"
cd "$WORK"

# GET from aisoc. A new pod can be refused for some seconds until the NetworkPolicy
# controller knows its IP; without retries that loses the briefing and the auto mode.
api() {
  curl -fsS --connect-timeout 5 --retry 30 --retry-delay 1 --retry-max-time 60 \
    --retry-connrefused -H "Authorization: Bearer ${AISOC_RESPONDER_TOKEN:-${AISOC_INGEST_TOKEN:-}}" "$AISOC_URL$1"
}

# Is there a persisted login, ignoring tokens in the environment?
logged_in() {
  env -u CLAUDE_CODE_OAUTH_TOKEN -u ANTHROPIC_API_KEY claude auth status >/dev/null 2>&1
}

# Environment tokens take precedence over the login and break Remote Control, which also
# refuses to start with the image's CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC.
use_login() {
  unset CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC
}

brief() {
  if [ -n "${AISOC_URL:-}" ]; then
    api /api/v1/responder/brief > CLAUDE.md.new \
      && mv CLAUDE.md.new CLAUDE.md \
      || echo "warning: could not fetch briefing from $AISOC_URL" >&2
  fi
  [ -f CLAUDE.md ] || echo "# aisoc responder\n\nNo briefing available; ask the operator." > CLAUDE.md
}

SESSION_JSON='{}'
if [ -n "${AISOC_URL:-}" ] && [ "${1:-serve}" != login ]; then
  SESSION_JSON=$(api /api/v1/responder/session) || {
    echo "warning: could not fetch the session from $AISOC_URL; falling back to ask mode" >&2
    SESSION_JSON='{}'
  }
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
  if ! logged_in; then
    echo "Remote Control needs a one-time claude.ai login. Run in a terminal:" >&2
    echo "  kubectl -n <namespace> exec -it deploy/<responder> -- responder login" >&2
    echo "Waiting for it; the session starts by itself afterwards." >&2
    until logged_in; do sleep 5; done
  fi
  use_login
  echo "starting Claude Code Remote Control '$NAME' (mode: $MODE)"
  exec claude remote-control --name "$NAME" --permission-mode "$DEFAULT_MODE" --settings "$SETTINGS"
}

case "${1:-serve}" in
  attach)
    brief
    if logged_in; then use_login; fi
    exec claude --settings "$SETTINGS"
    ;;
  login)
    use_login
    exec claude auth login --claudeai
    ;;
  serve|*)
    brief
    if logged_in; then use_login; fi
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
