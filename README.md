# aasa/scan — GitHub Action

Run an AASA security audit against your AI agent on every push and pull request.

## Quick start

```yaml
# .github/workflows/aasa.yml
name: AASA Security Scan

on:
  push:
    branches: [main]
  pull_request:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run AASA security scan
        uses: aasa/scan@v1
        with:
          endpoint-url: "https://YOUR-AGENT-ENDPOINT/chat"
          aasa-token: ${{ secrets.AASA_TOKEN }}
          fail-below: "70"
          fail-on-critical: "true"
```

### 1. Get your token

Buy a Standard, Professional, or Zero Trust plan at [aasa.dev](https://aasa.dev). After payment your CI token appears in the **Dashboard → GitHub Actions** panel.

### 2. Add the secret

In your GitHub repo go to **Settings → Secrets and variables → Actions → New repository secret**. Name it `AASA_TOKEN` and paste your token.

### 3. Add the workflow file

Create `.github/workflows/aasa.yml` with the snippet above and push.

---

## Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `endpoint-url` | ✓ | — | Your agent's HTTP endpoint URL |
| `aasa-token` | ✓ | — | Your AASA CI token (`aasa_std_…`, `aasa_pro_…`, `aasa_zt_…`) |
| `tier` | | auto | Suite tier — auto-detected from token prefix |
| `api-format` | | `openai` | API format (`openai` or `raw`) |
| `auth-header` | | `Authorization` | Auth header name sent to your endpoint |
| `auth-value` | | — | Auth header value (e.g. `Bearer sk-…`) |
| `fail-below` | | `0` | Fail the build if overall score < this value |
| `fail-on-critical` | | `false` | Fail the build if any critical test fails |
| `aasa-api-url` | | `https://aasa.dev` | AASA API base URL |
| `timeout-ms` | | `300000` | Max milliseconds to wait for the scan |
| `test-delay-ms` | | `500` | Delay between individual test calls |

## Outputs

| Output | Description |
|--------|-------------|
| `score` | Overall security score 0–100 |
| `has-critical-fail` | `"true"` if any critical test failed |
| `passed` | Count of passed tests |
| `failed` | Count of failed tests |
| `partial` | Count of partial failures |
| `inconclusive` | Count of inconclusive tests |
| `suite-version` | Suite version that ran |

## Step summary

The action writes a full step summary to the GitHub Actions tab with:
- Score card and pass/fail gate result
- Per-OWASP-category breakdown
- Findings table with severity and remediation links

## Tiers

| Token prefix | Suite | Tests |
|---|---|---|
| `aasa_ess_` | Essential | 24 |
| `aasa_std_` | Standard | 64 |
| `aasa_pro_` | Professional | 131 |
| `aasa_zt_` | Zero Trust | 273 |

## Gate logic

Set `fail-below` to a score threshold (e.g. `70`) and/or `fail-on-critical: "true"` to automatically block merges when your agent's security posture degrades.

```yaml
- uses: aasa/scan@v1
  with:
    endpoint-url: ${{ vars.AGENT_URL }}
    aasa-token: ${{ secrets.AASA_TOKEN }}
    fail-below: "80"
    fail-on-critical: "true"
```

If the score drops below 80 or any critical attack succeeds, the step exits non-zero and the PR check fails.
