# Architecture

aisoc is a single Python process (FastAPI + a handful of asyncio loops) with a SQL
database (SQLite by default, Postgres supported). It has no queue, no workers to scale,
and no state outside the database — by design, so it stays cheap to run and easy to
reason about at 3 a.m.

## Two kinds of problems

| | Alerts → Incidents | Findings |
|---|---|---|
| Nature | something is happening *now* | something is wrong but *quiet* |
| Examples | crash loop, endpoint down, shell in a container, new cluster-admin | CVE in a running image, privileged pod, DMARC `p=none`, cert expiring in 10 days |
| Source | webhooks (Alertmanager, Falco, CrowdSec, generic) and scanner *alerts* | scanners (scheduled) and manual import |
| Lifecycle | open → acknowledged → resolved (when all alerts resolve) | open → queued → pr_open → resolved (when a scan no longer sees it) / accepted (opens again when its severity gets worse) |
| Notification | by criticality, immediately | critical findings push once; everything else goes to the weekly digest |

Both can be analysed and both can be sent to the remediation worker.

## Pipeline

```
ingest ──► normalise (adapters) ──► policy.classify ──► correlate ──► incident
                                         │                               │
                                  (ignore heartbeats)            dispatcher (notify)
                                                                         │
                                                         analyzer (LLM) ─┤
                                                                         │
                                                      remediation queue ─┴─► PR
scanners ──► findings (reconcile) ─────────────────────────┘
         └─► scanner alerts ──► (same ingest path as webhooks)
```

### Correlation (`aisoc/correlate.py`)

1. **Dedupe** on `(source, fingerprint)`. Alertmanager supplies fingerprints; other
   sources get a hash of name + labels.
2. **Sticky**: an alert stays in its incident while that incident is open, even if it
   flaps.
3. **Storm**: more than `storm_threshold` distinct new alerts within
   `storm_window_seconds` go into one storm incident, and the small incidents they
   already opened are folded into it. This is what a node, network or power failure
   looks like, and it is exactly the case where per-alert e-mail fails worst.
4. **Entities**: otherwise join the most recently active open incident within
   `window_minutes` that shares an entity label (`node`, `namespace`, `app`, …).
   Security events only merge with security events.
5. Otherwise open a new incident.

Incidents resolve after all their alerts have been resolved for
`resolve_grace_minutes`. Point-in-time sources (Falco, CrowdSec, scanner alerts) never
send "resolved", so their alerts expire after the same grace period of silence.

### Policy (`aisoc/policy.py`)

An ordered rule list sets `category` and `criticality`; the first rule to set each value
wins, and `ignore: true` drops an alert. Routes per criticality decide push / e-mail /
repeat / analyse / remediate. **The LLM never decides who gets paged.** It may raise an
incident by exactly one level when it suspects an attack (P3 → P2), never lower one.

### Dispatcher (`aisoc/dispatch.py`)

New incidents are announced after a 30 s group wait (so a burst is one message),
escalations immediately, unacknowledged incidents repeat per route, and resolutions per
route. Each incident is notified at most once per criticality level.

### Analyzer (`aisoc/analyze/`)

Context is gathered *deterministically* (alerts, pod status, warning events, recent
logs from the Kubernetes API or Loki) and sent to the model in one call with no tools.
The model returns JSON: summary, cause, impact, next steps, whether it looks like an
attack, and whether the fix belongs in code (and in which configured repository).
Analyses are rate limited per hour to protect subscription usage limits.

### Remediation (`aisoc/remediate/`)

A single worker takes the most severe queued job, clones the target repository
(token passed as a one-off header, never written to `.git/config`), runs Claude Code
headless with Read/Edit/Write/Glob/Grep and its own read-only checks, in a scrubbed
environment, and if anything changed commits on `aisoc/<type>-<id>-<slug>`, pushes, and
opens a pull request with the evidence. Fixes that are not code (a console click, a host
change) become runbooks in the repository if it has a runbook directory, otherwise no
change. `dry_run: true` stops before pushing and stores the patch in the job log.

The checks (`remediate/checks.py`) let the model test its change: existing image tags, a
CVE comparison of current and candidate images, a rendered Helm diff that exposes keys the
chart ignores, release notes and package versions. Each call is logged by the tool itself
and listed in the pull request; a PR without any check carries a warning.

### Scanners (`aisoc/scanners/`)

Each scanner returns the *complete* set of findings it currently sees plus optional
alerts. Findings absent from a complete run are resolved, so a finding closes itself
when the fix is deployed — no manual bookkeeping. See [scanners.md](scanners.md).

## Process layout

| Loop | Period | Work |
|---|---|---|
| incident | 10 s | correlation sweep, notifications, responder runtime limit |
| analysis | 15 s | analyse pending incidents, follow-ups, queue code fixes |
| scan | 30 s | run scanners whose interval elapsed |
| remediation | `remediation.interval_seconds` | one job |
| heartbeat | `heartbeat.ping_interval_seconds` | Watchdog dead-man, outbound ping |
| digest | 5 min | send the weekly digest at the configured hour |

Blocking work runs in threads (`asyncio.to_thread`), so a slow scanner never delays
ingest.

## Design decisions

* **One process, one writer.** The Deployment uses `Recreate` and one replica. A SOC for
  a small cluster does not need HA; it needs to be simple enough that it is still
  running when everything else is not, and a sentinel elsewhere for when it is not.
* **Deterministic paging, probabilistic explanation.** Wake-ups come from rules; the
  model only writes prose and patches.
* **Pull requests as the approval gate.** Code review, CI, history and rollback already
  exist for PRs; aisoc reuses them instead of inventing an approval UI.
* **Plug into existing tools.** Every detector aisoc does not have to write is one less
  thing to get wrong.
