# Example threat-intel snapshot

`example-snapshot.json` is an unsigned evidence envelope in the format the sync
writes under `evidence/threat_intel/`. Its one vulnerability, `CVE-2099-0001`,
is fictional. CI runs the exposure check against every example with it, so the
offline pull-request gate is exercised on every build:

```bash
python -m ardoq_sync.intel.exposure_check examples/architecture-repository \
  --snapshot examples/threat-intel/example-snapshot.json --fail-on exploited --max-age-days 36500
```

Real snapshots come from the sync and are wired in through the
`INTEL_SNAPSHOT_PATH` repository variable.
