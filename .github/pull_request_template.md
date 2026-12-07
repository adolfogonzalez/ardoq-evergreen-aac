## Summary

<!-- What changes and why. -->

## Risk and threat references

<!--
Required when this pull request changes an architecture manifest.
List the affected risk IDs (for example RISK-0001) and any threat-model
references, or write one line: "No risk impact: <reason>".
A change to a repository's policies/ also needs one line:
"Policy change: <reason>".
-->

## Test plan

- [ ] `ruff check .`
- [ ] `mypy`
- [ ] `pyright`
- [ ] `pytest --cov=ardoq_sync`
