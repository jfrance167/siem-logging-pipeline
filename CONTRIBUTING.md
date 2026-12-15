# Contributing to the logging pipeline

Changes to the generator, event schema and verification logic should include a reproducible synthetic example. Document effects on Alloy parsing, Loki queries and Grafana panels together.

## Replay without Docker

From the repository root, use Python 3.10 or newer. CI tests 3.10, 3.13 and 3.14. These commands use the standard library. Choose a fresh name for the output because the generator replaces an existing file.

```sh
python -m py_compile scripts/generator.py scripts/verify_pipeline.py tests/test_pipeline.py
python -W error -m unittest discover -s tests -v
python scripts/generator.py --mode brute-force --count 7 --base-time 2026-01-01T00:00:00Z --output demo-events.jsonl
```

Compilation should be silent and tests should finish with `OK`. The generator exits 0 and writes seven JSON lines. Each has a UTC `timestamp`, an `event_id`, a `source_ip`, the `brute_force` scenario and a `failure` outcome. Invalid CLI syntax exits 2. The fixed timestamp makes the event times predictable. Supply `--run-id` with a fresh UUID to label events for a specific run. Use recent events for any separate live ingestion check.

## Before submitting

- Use fictional users and documentation addresses only. Mock Loki responses and use a fixed clock in tests. Keep generated files, credentials and local service data out of commits.
- Preserve event fields and CLI behavior. Explain any change in the five-failure threshold or query window.
- Report the Python version and offline test results. Identify any separate Compose checks and their limits. See the [security policy](SECURITY.md).
