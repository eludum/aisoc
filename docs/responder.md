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

## Fix it (auto)

With `responder.allow_auto: true`, notifications that carry a launch button also offer
**Fix it (auto)**. The responder then starts with permission prompts *bypassed* and an
opening instruction to confirm, contain and fix the incident, reversible actions first,
with a timeline at the end. It appears in the Claude app under Remote Control like any
session: open it to watch, interrupt or redirect it. When that session ends the pod keeps
serving Remote Control, in the mode it was launched with, until it is stopped.

What it can do is still bounded by the service account (`rbacMode`): with `containment`
it cannot read Secrets, create workloads or change RBAC beyond deleting bindings. Tapping
the button *is* the approval, so only enable this if you are comfortable with that trade.

Which incidents get launch buttons: `launch_criticalities` (default `[P1]`) and
`launch_security_only` (default true). E-mail links open a confirm page first, because
mail security scanners pre-fetch links.

## Driving it

* **Phone:** Claude app → Code → Remote Control → `<cluster>-responder`.
  With `responder.public_launch_url` set, P1 security pushes carry a **Launch responder**
  button that starts it in one tap (expose only `/api/v1/responder/launch` publicly).
* **Terminal:** `kubectl -n aisoc exec -it deploy/aisoc-responder -- responder attach`.

Read-only `kubectl get/describe/logs/top` runs without asking; **every other command asks
you first**, including every mutating `kubectl` call. The session stops after
`max_runtime_minutes` (default 4 h) or when you press *Stop* in the UI.

## Authentication

Remote Control needs a full claude.ai login. Launch the responder, then log in **once**:

```sh
kubectl -n aisoc exec -it deploy/aisoc-responder -- responder login
```

Open the printed URL, sign in with the same account as your Claude app, and paste the code
back. The login persists on the responder's volume, and the waiting pod starts Remote
Control within seconds. Do this at install time, not during an incident.

`CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) and `ANTHROPIC_API_KEY` are
inference-only and **cannot** start Remote Control. Without a login they still work for the
terminal path (`responder attach`) if you add them to `responder.secretKeys`; with one, the
responder ignores them.

### Credentials in the pod

The session reads untrusted alert and log text, so the pod gets only the keys of
`existingSecret` listed in `responder.secretKeys` (default: `AISOC_RESPONDER_TOKEN`). Add a
random `AISOC_RESPONDER_TOKEN` to the secret and set
`config.responder.api_token: "${AISOC_RESPONDER_TOKEN}"`. It can read the briefing, incidents
and findings, and cannot change anything in aisoc.

This limits what the pod is handed, not what its service account can reach: `containment`
includes `exec` into pods, and a process in another pod can read that pod's environment.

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
