# Security & Automation Tooling Showcase

Sanitized reference utilities demonstrating two practical engineering workflows:

1. **Evidence Packager (`src/package_finding.py`):** Redacts common token patterns from text/log artifacts, copies evidence into a timestamped bundle, computes SHA-256 digests, and generates a structured Markdown report (`REPORT.md`) plus `manifest.json`.
2. **Daemon Guardrails (`src/baxter_guardrails.py`):** Enforces fail-closed HashiCorp Vault (`hvac`) secret loading, a file-based kill switch (`KILL_SWITCH`), consecutive-error circuit breaking, per-run action caps, and an explicit live-execution gate.

## Environment Setup

```zsh
cd /Users/milord081597/security/public_showcase
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install hvac
```

## Quick-Start Usage

### Evidence Packager (`src/package_finding.py`)

Package sanitized sample artifacts into a timestamped output bundle with `REPORT.md`, `manifest.json`, and SHA-256 checksums:

```zsh
python3 src/package_finding.py \
  --program "Example Bug Bounty Program" \
  --title "Example Authorization Check on Resource Endpoint" \
  --severity Medium \
  --target-url "https://example.invalid/api/v1/resource/123" \
  --notes "Sanitized reproduction summary and impact notes." \
  --files /tmp/sample_evidence.txt \
  --out-root /tmp/showcase_bundles
```

### Daemon Guardrails (`src/baxter_guardrails.py`)

Verify module import and inspect guardrail defaults (`live_enabled=False`, kill-switch path, consecutive-error threshold, and per-run order cap) without enabling live execution:

```zsh
python3 -c 'import src.baxter_guardrails as g; print(g.TradingGuardrails.from_env_and_args(live_flag=False))'
```

## Safety & Usage Notes

- All examples use local environment variables, non-production test inputs, or synthetic placeholders—never live credentials or production secrets.
- Keep live execution disabled (`live_flag=False` and `BAXTER_LIVE_TRADING` unset/false) during testing, and use a `KILL_SWITCH` file to halt execution immediately when needed.
- Always run `git status` and `git diff` before committing to verify no tokens, secrets, `.venv/`, or sensitive artifacts are included.
