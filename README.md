# Security & Automation Tooling Showcase

Sanitized reference utilities demonstrating two practical workflows:

1. **Evidence Packager (`src/package_finding.py`):** Redacts common token patterns from text/log artifacts, copies evidence into a timestamped bundle, computes SHA-256 digests, and generates a structured Markdown report (`REPORT.md`) plus `manifest.json`.
2. **Daemon Guardrails (`src/baxter_guardrails.py`):** Enforces fail-closed HashiCorp Vault (`hvac`) secret loading, a file-based kill switch (`KILL_SWITCH`), consecutive-error circuit breaking, per-run action caps, and an explicit live-execution gate.

## Usage Notes
- All examples use placeholder endpoints, sample values, and local environment variables.
- Do not commit credentials, tokens, private keys, or sensitive engagement data.
