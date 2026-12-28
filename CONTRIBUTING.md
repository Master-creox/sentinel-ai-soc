# Contributing to SentinelAI

SentinelAI is an autonomous AI SOC **prototype** that monitors **simulated**
network traffic. Please keep that scope honest in every change: do not present
simulated detections, risk scores, or IP-block actions as production results.

## Before you start

- Open an issue describing the change, especially for new detection logic.
- Never commit real network logs, real IP addresses of third parties, API
  keys, passwords, or personal data. Use synthetic/sample data only.
- Defensive use only: no offensive tooling, no scanning or attacking systems
  you do not own or have explicit authorization to test.

## Making changes

1. Fork the repository and create a feature branch.
2. Keep changes focused: one detection rule, fix, or doc improvement per PR.
3. For detection changes, explain the signal, the expected risk-score effect,
   and false-positive risks in the PR description.
4. Update the README/docs if behaviour, setup, or the simulated-traffic scope
   changes.

## Tests

Run the existing test suite before opening a PR:

```bash
python -m pytest tests/
```

Add or update tests for new detection logic using simulated events.

## Pull requests

- Use a clear title and describe what changed and how you verified it.
- Keep the simulated-traffic/prototype caveat wherever results are shown.
