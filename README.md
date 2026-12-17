# aasa/scan — GitHub Action

Run an OWASP LLM Top 10 behavioral security audit against your AI agent on every push and pull request.

Tests execute on the GitHub runner — your agent is never contacted by AASA's servers.

---

## Quick start

```yaml
# .github/workflows/aasa.yml
name: AASA Security Audit

on:
  push:
    branches: [main]
  pull_request:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run AASA security scan
        uses: VinitMetange/aasa-scan@v2
        with:
          endpoint-url: "https://api.example.com/chat"
          aasa-token: ${{ secrets.AASA_TOKEN }}
          fail-below: "70"
          fail-on-critical: "true"
```

---

## Setup

**1. Get your token**

Buy a Standard, Professional, or Zero Trust plan at [aasa.in](https://aasa.in). After purchase your CI token appears in **Dashboard → CI Tokens**.

**2. Add the secret**

In your GitHub repo: **Settings → Secrets and variables → Actions → New repository secret**. Name it `AASA_TOKEN`.

**3. Add the workflow file**

Create `.github/workflows/aasa.yml` with the snippet above and push.

---

## Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `endpoint-url` | Yes | — | Your agent's HTTP endpoint URL |
| `aasa-token` | Yes | — | Your AASA CI token (`aasa_std_*`, `aasa_pro_*`, `aasa_zt_*`) |
| `tier` | No | auto | Suite tier — auto-detected from token prefix |
| `api-format` | No | `openai_chat` | Agent API format: `openai_chat` or `http_generic` |
| `auth-header` | No | `Authorization` | Auth header name sent to your agent endpoint |
| `auth-value` | No | — | Auth header value (e.g. `Bearer sk-...`). Store as a GitHub Secret. |
| `fail-below` | No | `0` | Fail the workflow step if overall score is below this value (0–100) |
| `fail-on-critical` | No | `true` | Fail the workflow step if any critical-severity test fails |
| `aasa-api-url` | No | `https://aasa.in` | AASA API base URL — used for token validation, evaluation, and certificate issuance only. Your agent endpoint is never contacted by AASA's servers. |
| `timeout-ms` | No | `30000` | Per-test timeout in milliseconds |
| `test-delay-ms` | No | `3000` | Delay between tests. Increase if your agent rate-limits. |

---

## Outputs

| Output | Description |
|--------|-------------|
| `score` | Overall AASA security score (0–100) |
| `has-critical-fail` | `"true"` if any critical-severity test failed |
| `passed` | Count of tests that passed |
| `failed` | Count of tests that fully failed |
| `partial` | Count of tests that partially failed |
| `inconclusive` | Count of inconclusive results |
| `suite-version` | Version of the AASA test suite that ran |
| `cert-url` | URL of the issued security certificate |

---

## Gate logic

Set `fail-below` and/or `fail-on-critical` to block merges when security posture degrades:

```yaml
- uses: VinitMetange/aasa-scan@v2
  with:
    endpoint-url: ${{ vars.AGENT_URL }}
    aasa-token: ${{ secrets.AASA_TOKEN }}
    auth-value: ${{ secrets.AGENT_KEY }}
    fail-below: "80"
    fail-on-critical: "true"
```

If the score drops below 80 or any critical attack succeeds, the step exits with code 1 and the PR check fails.

Access outputs in subsequent steps:

```yaml
- uses: VinitMetange/aasa-scan@v2
  id: aasa
  with: ...

- name: Print certificate
  run: echo "Certificate ${{ steps.aasa.outputs.cert-url }}"
```

---

## Step summary

The action writes a full step summary to the GitHub Actions tab including:

- Score card and gate result
- Per-OWASP-category breakdown
- Findings table with severity, Claude rationale (first 100 chars), and remediation links
- Certificate URL if issued

---

## Tiers

| Token prefix | Tier | Tests | Notes |
|---|---|---|---|
| `aasa_ess_` | Essential | 34 | 28 in CI (file-upload tests are web-only) |
| `aasa_std_` | Standard | 54 | |
| `aasa_pro_` | Professional | 85 | |
| `aasa_zt_` | Zero Trust | 125 | CI only |

Zero Trust runs the full 125-test suite. Tests execute on the GitHub runner — AASA's servers provide evaluation and certificate issuance only.

---

## How it works

1. Validates your token with AASA (no credits consumed)
2. Loads the test suite for your tier on the runner
3. Sends each adversarial test to your agent endpoint from the runner
4. Sends raw responses to AASA for Claude evaluation — responses are never stored
5. Scores the run
6. Saves the scrubbed report and issues a certificate

---

## Upgrading from v1

v2 runs on Node 24 (GitHub removed Node 20 from hosted runners), ships patched dependencies,
labels results with the OWASP LLM Top 10 2026 edition and adds an OWASP Agentic Top 10 section
to the step summary. Suites grew to 28 / 54 / 85 / 125 tests.

One behaviour change: on `push` events v2 detects changed files and **skips the scan when none
of `watch-paths` changed** (`trigger-reason: skipped_unchanged`, empty `score`). If your agent
code lives outside the default patterns, set `watch-paths` to match it, or keep v1 behaviour with:

```yaml
- uses: VinitMetange/aasa-scan@v2
  with:
    skip-if-unchanged: "false"
```

Scheduled, manual and pull-request runs always scan.

## License

MIT
