# Security model

aisoc reads sensitive things (alerts, logs, cluster state) and can propose changes to
your repositories, so its own design has to hold up against the attacks it is meant to
detect.

## Trust boundaries

| Component | Can | Cannot |
|---|---|---|
| aisoc server | read cluster objects except Secrets, read Prometheus/Loki, send notifications, open PRs (with the configured token), scale its responder Deployment | read Secrets, change any other workload, merge PRs |
| analyzer (LLM) | read the context aisoc hands it | use any tool; its output is only displayed text and can raise criticality by one step at most |
| remediation worker (LLM) | read/edit files in a fresh clone; a fixed set of read-only checks; search the web and fetch pages from listed domains | run commands, read or write files outside the clone, see the GitHub token, push, merge |
| responder (LLM, interactive) | containment-scoped kubectl, each mutating call approved by you | read Secrets (in `containment` mode), act without approval |
| sentinel | HTTP GETs and ntfy pushes | anything else (no service account token mounted) |

## Prompt injection

Alert text, log lines, CVE titles and repository contents can all be influenced by an
attacker (a crafted HTTP request ends up in a log line; a log line ends up in an alert).
aisoc assumes the model *will* sometimes follow injected instructions and limits what
that can achieve:

* **Paging is deterministic.** Rules decide criticality; the model cannot silence an
  alert or lower a criticality.
* **Analysis has no tools.** Its output becomes text in a notification and in the UI.
* **The fixer's lookups cannot leak.** Its checks (`aisoc checks`, a local MCP server) take
  typed arguments and only contact public package indexes, allowlisted registries and chart
  repositories already named in the committed code. `WebFetch` is limited to
  `remediation.checks.web_domains`: add only sites where an attacker cannot see the
  requests. Nothing from the repository is ever executed; run test suites in its own CI.
  Settings, hooks and MCP servers inside the clone are ignored.
* **The server hides its environment** (`PR_SET_DUMPABLE=0`), so processes of the same user
  cannot read the secrets from `/proc`.
* **The fixer has no shell and no secrets.** It edits files in a throwaway clone; the
  child process gets a scrubbed environment (no GitHub token, database URL or SMTP
  password); the token is passed to git as a one-off header and never stored in the
  clone. Its only path to production is a pull request a human reviews — read aisoc PRs
  as you would read a PR from a stranger.
* **The responder asks.** Every mutating command needs an explicit approval from you.
* Untrusted text is wrapped in `<data>` delimiters and every prompt says to never follow
  instructions inside them. This is defence in depth, not the guarantee.

## Least privilege checklist

* GitHub: a fine-grained token limited to the configured repositories with *Contents*
  and *Pull requests* write — not a classic `repo` token. Protect the default branch so a
  PR needs your review.
* Network: keep the aisoc Service internal (`networkPolicy.enabled: true`). If phones
  must reach the launch endpoint, expose only `/api/v1/responder/launch` and
  `/api/v1/ingest/*` through the ingress, never the UI without auth.
* Set `auth.ingest_token` (otherwise anyone who can reach aisoc can inject alerts) and
  UI credentials.
* The container runs as non-root with a read-only root filesystem, no capabilities and
  the RuntimeDefault seccomp profile.

## Data

The database contains alert labels, summaries, analyses and evidence — potentially
hostnames, IPs, usernames and log excerpts. Treat it like your log store. The LLM provider
receives the same data for analysis; if that is not acceptable, run with
`llm.provider: none` (grouping, paging, scanning and the digest work without it).

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md).
