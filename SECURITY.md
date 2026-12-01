# Security policy

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/eludum/aisoc/security/advisories/new)
rather than a public issue. You will get an acknowledgement within a few days.

In scope: anything that lets an outsider inject or suppress alerts without the ingest
token, read data without UI credentials, escalate the permissions of aisoc, its
remediation worker or its responder beyond what [docs/security.md](docs/security.md)
describes, or make the fixer leak credentials.

Prompt-injection reports are welcome when they cross one of those boundaries (e.g. make
an analysis lower a criticality, or make the fixer run a command); "the model wrote a
misleading summary" alone is a known limitation.
