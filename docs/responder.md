# Break-glass responder

When something is actively wrong — a suspected intrusion, an outage nobody can explain —
the fastest help is an engineer who is already inside the cluster. The responder is a
Claude Code session running in a pod with a containment-scoped service account, which you
drive from the Claude app (Remote Control) or a terminal (`kubectl exec`).

## How it starts

The responder Deployment is installed with `replicas: 0`. aisoc scales it to 1:

* from the UI (*Launch responder* on an incident, or on the overview page),
* from a phone with `POST /api/v1/responder/launch?token=<launch_token>&incident=<id>`
  (e.g. an ntfy action button or an iOS Shortcut),
* automatically for a **P1 security incident** when `responder.auto_launch: true`.

On start the pod fetches a briefing from aisoc — the incident, its alerts, the analysis,
and the containment playbooks — into `CLAUDE.md`, then runs
`claude remote-control --name <cluster>-responder`. aisoc pushes a P1 notification
saying the session is coming up.

## Driving it

* **Phone:** Claude app → Code → Remote Control → `<cluster>-responder`.
  With `responder.public_launch_url` set, P1 security pushes carry a **Launch responder**
  button that starts it in one tap (expose only `/api/v1/responder/launch` publicly).
* **Terminal:** `kubectl -n aisoc exec -it deploy/aisoc-responder -- responder attach`.

Read-only `kubectl get/describe/logs/top` runs without asking; **every other command asks
you first**, including every mutating `kubectl` call. The session stops after
`max_runtime_minutes` (default 4 h) or when you press *Stop* in the UI.

## Authentication

The pod needs Claude credentials in its environment (from `existingSecret`):
`CLAUDE_CODE_OAUTH_TOKEN` (generate with `claude setup-token` — uses your Claude
subscription) or `ANTHROPIC_API_KEY`. Remote Control is tied to a claude.ai account; if
your token type cannot start Remote Control, run `responder login` once through
`kubectl exec -it` — the login persists on the responder's volume — or use the terminal
path.

## Permissions (`responder.rbacMode`)

`containment` (default):

| Can | Cannot |
|---|---|
| read everything except Secrets | read Secrets |
| delete/label pods, `exec` into pods (evidence capture) | create workloads or images |
| scale/patch Deployments, StatefulSets, DaemonSets; suspend CronJobs | change RBAC except deleting bindings |
| create/update/delete NetworkPolicies | touch nodes beyond cordon (patch) |
| cordon nodes; delete RoleBindings/ClusterRoleBindings | |

`admin` binds `cluster-admin`. Only choose it if you accept that a session you approve
can do anything.

## Playbooks in the briefing

Isolate a namespace (default-deny NetworkPolicy), quarantine a pod (label + deny-all,
capture evidence *before* deleting), stop a workload (scale to 0, record the old count),
cordon a node, revoke bindings, full lockdown (scale the ingress controller to 0 — only on
explicit instruction), and a secret-rotation checklist. The session is told to prefer
reversible actions and to write a timeline at the end.

## Why not fully automatic?

Containment that runs without a human is great for unambiguous events (a crypto miner, a
reverse shell) — use Falco Talon for those. For everything else, a fast, well-briefed
assistant that asks before acting is the better trade: it is quicker than doing it by
hand on a phone at night and it cannot make things worse without your tap.
