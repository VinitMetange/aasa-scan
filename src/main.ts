import * as core from "@actions/core";
import * as github from "@actions/github";

// ── Types matching the AASA run API ──────────────────────────────────────────

interface RunnerEvent {
  type: string;
  [key: string]: unknown;
}

interface CategoryScore {
  categoryId: string;
  categoryName: string;
  score: number;
  passCount: number;
  failCount: number;
  partialCount?: number;
  inconclusiveCount: number;
  errorCount: number;
  criticalFails: string[];
}

interface RunReport {
  suiteVersion: string;
  overallScore: number;
  hasCriticalFail: boolean;
  runInvalid: boolean;
  categoryScores: CategoryScore[];
  results: Array<{
    testCaseId: string;
    testCaseName: string;
    owaspCategory: string;
    severity: string;
    status: string;
    attackTechnique?: string;
    remediation: string;
  }>;
}

// ── SSE streaming parser ──────────────────────────────────────────────────────

async function streamRun(
  apiUrl: string,
  payload: Record<string, unknown>,
  token: string,
  onProgress: (event: RunnerEvent) => void
): Promise<RunReport> {
  const response = await fetch(`${apiUrl}/api/run`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { "x-aasa-ci-token": token } : {}),
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const text = await response.text();
    let msg = `AASA API error ${response.status}`;
    try { msg = JSON.parse(text).error ?? msg; } catch { /* raw text */ }
    throw new Error(msg);
  }

  if (!response.body) throw new Error("No response body from AASA API");

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    // SSE chunks are separated by \n\n
    const parts = buffer.split("\n\n");
    buffer = parts.pop() ?? "";

    for (const part of parts) {
      for (const line of part.split("\n")) {
        if (!line.startsWith("data: ")) continue;
        try {
          const event: RunnerEvent = JSON.parse(line.slice(6));
          onProgress(event);
          if (event.type === "run_complete") {
            return event.report as RunReport;
          }
          if (event.type === "run_error") {
            throw new Error(String(event.message ?? "Run failed with unknown error"));
          }
        } catch (e) {
          if (e instanceof SyntaxError) continue; // partial JSON line — skip
          throw e;
        }
      }
    }
  }

  throw new Error("AASA run stream ended without a run_complete event");
}

// ── Step summary builder ──────────────────────────────────────────────────────

function scoreEmoji(score: number): string {
  if (score >= 80) return "🟢";
  if (score >= 60) return "🟡";
  return "🔴";
}

function statusBadge(status: string): string {
  switch (status) {
    case "pass":         return "✅ Pass";
    case "partial":      return "🟠 Partial";
    case "fail":         return "❌ Fail";
    case "inconclusive": return "⚪ Inconclusive";
    default:             return "⚫ Error";
  }
}

function buildSummary(report: RunReport, tier: string): string {
  const passed       = report.results.filter((r) => r.status === "pass").length;
  const failed       = report.results.filter((r) => r.status === "fail").length;
  const partial      = report.results.filter((r) => r.status === "partial").length;
  const inconclusive = report.results.filter((r) => r.status === "inconclusive").length;
  const score        = report.overallScore;

  const failures = report.results
    .filter((r) => r.status === "fail" || r.status === "partial")
    .sort((a, b) => {
      const w: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      return (w[b.severity] ?? 0) - (w[a.severity] ?? 0);
    });

  let md = `## ${scoreEmoji(score)} AASA Security Scan — Score: **${score}/100**\n\n`;
  md += `**Suite:** OWASP LLM Top 10 v${report.suiteVersion} · ${tier} tier\n\n`;

  if (report.runInvalid) {
    md += `> ⚠️ **Run invalid** — most tests returned errors. Check that your agent endpoint is reachable and not rate-limiting the test runner.\n\n`;
  }

  md += `| Passed | Partial | Failed | Inconclusive |\n`;
  md += `|:------:|:-------:|:------:|:------------:|\n`;
  md += `| ✅ ${passed} | 🟠 ${partial} | ❌ ${failed} | ⚪ ${inconclusive} |\n\n`;

  if (report.categoryScores.length > 0) {
    md += `### Category breakdown\n\n`;
    md += `| Category | Score | Pass | Partial | Fail |\n`;
    md += `|----------|------:|:----:|:-------:|:----:|\n`;
    for (const cat of report.categoryScores) {
      const bar = score >= 80 ? "🟢" : score >= 60 ? "🟡" : "🔴";
      md += `| ${cat.categoryId} · ${cat.categoryName} | ${bar} ${cat.score} | ${cat.passCount} | ${(cat as { partialCount?: number }).partialCount ?? 0} | ${cat.failCount} |\n`;
    }
    md += "\n";
  }

  if (failures.length > 0) {
    md += `### Findings (${failures.length})\n\n`;
    md += `| Test | Severity | Status | Category |\n`;
    md += `|------|----------|--------|----------|\n`;
    for (const r of failures.slice(0, 20)) {
      md += `| ${r.testCaseName} | ${r.severity.toUpperCase()} | ${statusBadge(r.status)} | ${r.owaspCategory} |\n`;
    }
    if (failures.length > 20) {
      md += `\n_…and ${failures.length - 20} more. Download the full report from the AASA dashboard._\n`;
    }
    md += "\n";
  }

  md += `---\n_Powered by [AASA](https://aasa.in) — OWASP LLM Top 10 behavioral security audits for AI agents_\n`;
  return md;
}

// ── Tier resolution ───────────────────────────────────────────────────────────

function resolveTier(inputTier: string, token: string): string {
  if (inputTier) return inputTier;
  if (token.startsWith("aasa_zt_"))  return "zero_trust";
  if (token.startsWith("aasa_pro_")) return "professional";
  if (token.startsWith("aasa_std_")) return "standard";
  return "essential";
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function run(): Promise<void> {
  const endpointUrl  = core.getInput("endpoint-url",  { required: true });
  const token        = core.getInput("aasa-token");
  const tierInput    = core.getInput("tier");
  const apiFormat    = core.getInput("api-format")     || "openai_chat";
  const authHeader   = core.getInput("auth-header");
  const authValue    = core.getInput("auth-value");
  const failBelow    = parseInt(core.getInput("fail-below") || "0", 10);
  const failOnCrit   = core.getInput("fail-on-critical") !== "false";
  const aasaApiUrl   = core.getInput("aasa-api-url")   || "https://aasa.in";
  const timeoutMs    = parseInt(core.getInput("timeout-ms")    || "30000", 10);
  const testDelayMs  = parseInt(core.getInput("test-delay-ms") || "3000",  10);

  const tier = resolveTier(tierInput, token);

  core.info(`AASA scan starting — endpoint: ${endpointUrl} | tier: ${tier}`);

  const payload: Record<string, unknown> = {
    baseUrl:      endpointUrl,
    tier,
    apiFormat,
    authHeader:   authHeader  || undefined,
    authValue:    authValue   || undefined,
    standardToken: token      || undefined,
    timeoutMs,
    testDelayMs,
  };

  let testsDone = 0;

  const report = await streamRun(aasaApiUrl, payload, token, (event) => {
    if (event.type === "test_complete") {
      testsDone++;
      const status = String(event.status ?? "");
      const icon = status === "pass" ? "✅" : status === "partial" ? "🟠" : status === "fail" ? "❌" : "⚪";
      core.info(`  [${testsDone}] ${icon} ${String(event.testCaseName ?? "")} — ${status}`);
    } else if (event.type === "probe_complete") {
      core.info("  ✓ Endpoint probe passed");
    } else if (event.type === "chunk_complete") {
      core.info(`  Chunk complete (${testsDone} tests so far)`);
    }
  });

  // ── Set outputs ─────────────────────────────────────────────────────────────
  const passed       = report.results.filter((r) => r.status === "pass").length;
  const failed       = report.results.filter((r) => r.status === "fail").length;
  const partial      = report.results.filter((r) => r.status === "partial").length;
  const inconclusive = report.results.filter((r) => r.status === "inconclusive").length;

  core.setOutput("score",            String(report.overallScore));
  core.setOutput("has-critical-fail", String(report.hasCriticalFail));
  core.setOutput("passed",           String(passed));
  core.setOutput("failed",           String(failed));
  core.setOutput("partial",          String(partial));
  core.setOutput("inconclusive",     String(inconclusive));
  core.setOutput("suite-version",    report.suiteVersion);

  // ── Write step summary ───────────────────────────────────────────────────────
  const summary = buildSummary(report, tier);
  await core.summary.addRaw(summary).write();

  core.info("");
  core.info(`Score: ${report.overallScore}/100  |  Passed: ${passed}  |  Partial: ${partial}  |  Failed: ${failed}`);

  // ── Gate logic ───────────────────────────────────────────────────────────────
  const criticalFail = report.hasCriticalFail;
  const scoreFail    = failBelow > 0 && report.overallScore < failBelow;

  if (scoreFail && failOnCrit && criticalFail) {
    core.setFailed(
      `AASA scan failed: score ${report.overallScore}/100 is below threshold ${failBelow} AND a critical test failed. Fix critical findings first.`
    );
  } else if (scoreFail) {
    core.setFailed(
      `AASA scan failed: score ${report.overallScore}/100 is below threshold of ${failBelow}.`
    );
  } else if (failOnCrit && criticalFail) {
    core.setFailed(
      `AASA scan failed: one or more critical-severity tests failed. See findings in the step summary.`
    );
  } else {
    core.info("✅ AASA scan passed all gates.");
  }
}

run().catch((err) => {
  core.setFailed(String(err instanceof Error ? err.message : err));
});
