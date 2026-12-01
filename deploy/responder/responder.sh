#!/bin/sh
# Break-glass responder entrypoint.
#
#   responder            (container command) fetch the briefing, then start a Claude Code
#                        Remote Control session you can drive from the Claude app.
#   responder attach     (kubectl exec -it) open an interactive Claude Code session in the
#                        same workspace, for when you are at a terminal.
#   responder login      one-time interactive login if you are not using a token.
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

# Permission rules: read-only kubectl verbs run without asking; everything else
# (including every mutating kubectl call) asks the operator first.
SETTINGS="$HOME/.responder-settings.json"
cat > "$SETTINGS" <<'EOF'
{
  "permissions": {
    "allow": [
      "Bash(kubectl get:*)", "Bash(kubectl describe:*)", "Bash(kubectl logs:*)",
      "Bash(kubectl top:*)", "Bash(kubectl auth can-i:*)", "Bash(kubectl events:*)",
      "Bash(curl -s:*)", "Bash(jq:*)", "Read", "Glob", "Grep"
    ],
    "defaultMode": "default"
  }
}
EOF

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
    NAME="${RESPONDER_SESSION_NAME:-aisoc-responder}"
    echo "starting Claude Code Remote Control session '$NAME'"
    # Remote Control keeps running and accepts sessions from claude.ai/code or the app.
    exec claude remote-control --name "$NAME" --permission-mode default --settings "$SETTINGS"
    ;;
esac
