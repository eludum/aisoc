# Contributing

Thanks for helping. aisoc aims to stay small: one process, readable rules, and
integrations with existing tools rather than re-implementations.

## Development

```bash
uv sync
uv run pytest
uv run ruff check src tests
uv run aisoc -c examples/aisoc.yaml config   # validate a config
```

## Guidelines

* **Deterministic paging.** Anything that decides whether a human is notified must be
  rule-based and tested. The LLM explains and proposes; it does not decide.
* **Least privilege.** New features that need more Kubernetes permissions must justify
  each verb in the PR, and the Helm chart's ClusterRole must stay free of Secrets.
* **Scanners return complete sets.** Stable keys, `complete=False` on partial failure.
* **Tests** for every adapter, policy change and scanner (use the fakes in
  `tests/test_pipeline.py`).
* Keep dependencies few; prefer `httpx` over vendor SDKs.

## Commit and PR style

Conventional commits (`feat:`, `fix:`, `docs:` …). Describe user-visible behaviour
changes in `CHANGELOG.md`.
