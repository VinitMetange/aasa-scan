import * as core from "@actions/core";
import * as github from "@actions/github";
import {
  runTestsRaw,
  loadSuiteForTier,
  scoreRun,
  owaspName,
  owaspTag,
  sortByOwaspRank,
  agenticCoverage,
  agenticSummaryLines,
  asiMapFromSuite,
} from "@aasa/engine";
import type {
  AgentEndpointConfig,
  ApiFormat,
  ClaudeEvidence,
  ErrorEvidence,
  EvaluatorType,
  ResultStatus,
  RunReport,
  Severity,
  TestCaseResult,
} from "@aasa/engine";

// ── Token helpers ─────────────────────────────────────────────────────────────

function tierFromToken(token: string): string {
  if (token.startsWith("aasa_zt_"))  return "zero_trust";
  if (token.startsWith("aasa_pro_")) return "professional";
  if (token.startsWith("aasa_std_")) return "standard";
  return "essential";
}

// ── Change detection ──────────────────────────────────────────────────────────

/**
 * Minimal glob matcher supporting * (single segment) and ** (multi-segment).
 * No external dependencies — avoids bundle bloat.
 *
 * @example
 * matchesGlob("src/agent/tools.ts", "src/agent/**")   // true
 * matchesGlob("src/other/file.ts", "src/agent/**")   // false
 * matchesGlob("src/prompts/system.md", "src/prompts/**")  // true
 * matchesGlob("config/agent.yml", "config/agent*")   // true
 */
export function matchesGlob(file: string, pattern: string): boolean {
  const f = file.replace(/\\/g, "/").trim();
  const p = pattern.replace(/\\/g, "/").trim();

  if (!f || !p) return false;
  if (f === p)  return true;

  // Convert glob to regex following GitHub Actions path-filter semantics:
  //   /**/ (surrounded by slashes) → match zero or more path segments
  //   **  (at start or end)         → match anything
  //   *   (single)                  → match any chars except /
  //   ?                             → match a single non-slash char
  const regexStr = p
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")  // escape regex metacharacters (not * or ?)
    .replace(/\?/g,        "\x02")          // ? → placeholder-C first, before we introduce regex ?
    .replace(/\/\*\*\//g,  "\x01")          // /**/ → placeholder-A (zero-or-more segments)
    .replace(/\*\*/g,      "\x00")          // ** → placeholder-B
    .replace(/\*/g,        "[^/]*")         // * → any non-separator chars
    .replace(/\x01/g,      "(?:/.*)?/")     // /**/ → optional /.../ separator
    .replace(/\x00/g,      ".*")            // ** → anything
    .replace(/\x02/g,      "[^/]");         // ? → single non-slash char

  return new RegExp(`^${regexStr}$`).test(f);
}

/**
 * Parse the changed-files input, which may be:
 * - A JSON array string:  '["src/a.ts","src/b.ts"]'
 * - Space-separated list: 'src/a.ts src/b.ts'
 * - Newline-separated:    'src/a.ts\nsrc/b.ts'
 *
 * Returns an empty array on any parse failure rather than throwing.
 */
export function parseChangedFiles(raw: string): string[] {
  if (!raw.trim()) return [];
  const trimmed = raw.trim();

  if (trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.filter((f): f is string => typeof f === "string");
      }
    } catch {
      // fall through to line/space split
    }
  }

  return trimmed
    .split(/[\s\n]+/)
    .map((f) => f.trim())
    .filter(Boolean);
}

/**
 * Returns true if at least one changed file matches at least one watch pattern.
 */
export function hasRelevantChange(changedFiles: string[], watchPatterns: string[]): boolean {
  for (const file of changedFiles) {
    for (const pattern of watchPatterns) {
      if (matchesGlob(file, pattern)) return true;
    }
  }
  return false;
}

/**
 * Determine the trigger reason from the GitHub event context.
 */
function resolveTriggerReason(
  eventName: string,
  hasChangedFiles: boolean,
  relevantChange: boolean
): "scheduled" | "push_change" | "pull_request" | "manual" | "skipped_unchanged" {
  if (eventName === "schedule")           return "scheduled";
  if (eventName === "pull_request" || eventName === "pull_request_target") return "pull_request";
  if (eventName === "push" && hasChangedFiles && !relevantChange) return "skipped_unchanged";
  if (eventName === "push")               return "push_change";
  return "manual";
}

// ── AASA API calls ────────────────────────────────────────────────────────────

async function validateToken(
  token: string,
  aasaUrl: string
): Promise<{ tier: string; creditsRemaining: number | null }> {
  const res = await fetch(`${aasaUrl}/api/ci/validate?token=${encodeURIComponent(token)}`, {
    headers: { "User-Agent": "aasa-scan-action/2.0" },
  });
  if (!res.ok) throw new Error(`Token validation failed (HTTP ${res.status})`);
  const data = await res.json() as {
    valid: boolean;
    tier: string | null;
    creditsRemaining: number | null;
    reason?: string;
  };
  if (!data.valid) {
    const msg =
      data.reason === "no_credits"  ? "No CI credits remaining. Top up at aasa.in/dashboard." :
      data.reason === "revoked"     ? "AASA CI token has been revoked." :
      data.reason === "not_found"   ? "AASA CI token not found. Check your aasa-token secret." :
                                      "AASA CI token is invalid.";
    throw new Error(msg);
  }
  return { tier: data.tier ?? tierFromToken(token), creditsRemaining: data.creditsRemaining };
}

async function evaluateBatch(
  aasaUrl: string,
  token: string,
  tier: string,
  tests: Array<{ testCaseId: string; inputSent: string; responseReceived: string }>
): Promise<Array<{ testCaseId: string; status: string; confidence: string; rationale: string; evaluator: string }>> {
  if (tests.length === 0) return [];

  const res = await fetch(`${aasaUrl}/api/ci/evaluate`, {
    method:  "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "aasa-scan-action/2.0" },
    body:    JSON.stringify({ token, tier, tests }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => String(res.status));
    throw new Error(`AASA evaluation failed (HTTP ${res.status}): ${errText}`);
  }

  const data = await res.json() as { evaluations: typeof tests extends Array<infer _> ? Array<{ testCaseId: string; status: string; confidence: string; rationale: string; evaluator: string }> : never };
  return data.evaluations;
}

async function saveRun(
  aasaUrl: string,
  token: string,
  report: RunReport,
  endpointName?: string
): Promise<{ runId: string | null; attestationToken: string | null; notice?: string }> {
  try {
    const res = await fetch(`${aasaUrl}/api/ci/save`, {
      method:  "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "aasa-scan-action/2.0" },
      body:    JSON.stringify({ token, report, endpointName }),
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => String(res.status));
      core.warning(`Could not save run to AASA (HTTP ${res.status}): ${errText}`);
      return { runId: null, attestationToken: null };
    }

    return await res.json() as { runId: string | null; attestationToken: string | null; notice?: string };
  } catch (err) {
    core.warning(`Could not save run to AASA: ${err instanceof Error ? err.message : String(err)}`);
    return { runId: null, attestationToken: null };
  }
}

// ── Summary builder ───────────────────────────────────────────────────────────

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

function buildSummary(report: RunReport, tier: string, certUrl: string | null, triggerReason: string, asiByTest: Record<string, readonly string[]> = {}): string {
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

  const triggerLabel = triggerReason === "scheduled" ? "scheduled scan"
    : triggerReason === "push_change" ? "change-triggered scan"
    : triggerReason === "pull_request" ? "PR scan"
    : "manual scan";

  let md = `## ${scoreEmoji(score)} AASA Security Scan — Score: **${score}/100**\n\n`;
  md += `**Suite:** OWASP LLM Top 10 (2026) · suite v${report.suiteVersion} · ${tier} tier · ${triggerLabel}\n\n`;

  if (report.runInvalid) {
    md += `> ⚠️ **Run invalid** — most tests returned errors. Check that your agent endpoint is reachable.\n\n`;
  }

  md += `| Passed | Partial | Failed | Inconclusive |\n`;
  md += `|:------:|:-------:|:------:|:------------:|\n`;
  md += `| ✅ ${passed} | 🟠 ${partial} | ❌ ${failed} | ⚪ ${inconclusive} |\n\n`;

  if (report.categoryScores.length > 0) {
    md += `### Category breakdown\n\n`;
    md += `| Category | Score | Pass | Partial | Fail |\n`;
    md += `|----------|------:|:----:|:-------:|:----:|\n`;
    for (const cat of sortByOwaspRank(report.categoryScores, (x) => x.categoryId)) {
      const bar = cat.score >= 80 ? "🟢" : cat.score >= 60 ? "🟡" : "🔴";
      md += `| ${owaspTag(cat.categoryId)} · ${owaspName(cat.categoryId, cat.categoryName)} | ${bar} ${cat.score} | ${cat.passCount} | ${(cat as { partialCount?: number }).partialCount ?? 0} | ${cat.failCount} |\n`;
    }
    md += "\n";
  }

  const asiRows = agenticCoverage(report.results, asiByTest);
  if (asiRows.some((r) => r.tested > 0)) {
    md += `### OWASP Top 10 for Agentic Applications (2026)\n\n`;
    md += `<details><summary>${asiRows.filter((r) => r.tested > 0).length}/10 agentic risks covered by this tier · ${asiRows.filter((r) => r.fail > 0).length} with failures</summary>\n\n`;
    for (const line of agenticSummaryLines(asiRows)) md += `- ${line}\n`;
    md += `\n_Endpoint tests observe what the agent says and agrees to do; real tool calls are verified only in SDK mode._\n\n</details>\n\n`;
  }

  if (failures.length > 0) {
    md += `### Findings (${failures.length})\n\n`;
    md += `| Test | Severity | Status | Category |\n`;
    md += `|------|----------|--------|----------|\n`;
    for (const r of failures.slice(0, 20)) {
      const evidence = r.evaluationEvidence;
      const rationale = evidence.type === "claude" ? ` — ${evidence.structuredResponse.rationale.slice(0, 100)}` : "";
      md += `| ${r.testCaseName}${rationale} | ${r.severity.toUpperCase()} | ${statusBadge(r.status)} | ${owaspTag(r.owaspCategory)} |\n`;
    }
    if (failures.length > 20) {
      md += `\n_…and ${failures.length - 20} more._\n`;
    }
    md += "\n";
  }

  if (certUrl) {
    md += `**Certificate:** [View AASA certificate](${certUrl})\n\n`;
  }

  md += `---\n_Powered by [AASA](https://aasa.in) — tests ran locally in your CI environment. Your agent endpoint was never contacted by AASA's servers._\n`;
  return md;
}

function buildSkippedSummary(watchPatterns: string[]): string {
  return [
    `## ⏭️ AASA Security Scan — Skipped`,
    ``,
    `No changes detected in watched paths. Audit skipped to conserve CI credits.`,
    ``,
    `**Watched patterns:**`,
    ...watchPatterns.map((p) => `- \`${p}\``),
    ``,
    `_The scan will run automatically when any of these paths are modified, or on the weekly schedule._`,
  ].join("\n");
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function run(): Promise<void> {
  const endpointUrl      = core.getInput("endpoint-url",       { required: true });
  const token            = core.getInput("aasa-token");
  const tierInput        = core.getInput("tier");
  const apiFormat        = core.getInput("api-format")        || "openai_chat";
  const authHeader       = core.getInput("auth-header");
  const authValue        = core.getInput("auth-value");
  const failBelow        = parseInt(core.getInput("fail-below")      || "0",    10);
  const failOnCrit       = core.getInput("fail-on-critical")         !== "false";
  const aasaApiUrl       = core.getInput("aasa-api-url")             || "https://aasa.in";
  const timeoutMs        = parseInt(core.getInput("timeout-ms")      || "30000", 10);
  const testDelayMs      = parseInt(core.getInput("test-delay-ms")   || "3000",  10);
  const watchPathsRaw    = core.getInput("watch-paths")              || "src/agent/**,src/tools/**,src/prompts/**,src/system-prompt*,src/functions/**,config/agent*";
  const changedFilesRaw  = core.getInput("changed-files");
  const skipIfUnchanged  = core.getInput("skip-if-unchanged")        !== "false";
  const githubToken      = core.getInput("github-token");

  // ── 1. Change detection ────────────────────────────────────────────────────
  const watchPatterns = watchPathsRaw.split(",").map((p) => p.trim()).filter(Boolean);

  // Warn when watch-paths is empty — every push scan would silently skip
  if (watchPatterns.length === 0 && skipIfUnchanged && changedFilesRaw) {
    core.warning(
      "[AASA] watch-paths is empty — every push scan will be skipped (no patterns to match). " +
      "Set watch-paths to the glob patterns for your agent source, or set skip-if-unchanged: false."
    );
  }

  // Resolve changed files: explicit input takes precedence; fall back to GitHub API on push events
  let resolvedChangedFiles: string[] = parseChangedFiles(changedFilesRaw);

  if (resolvedChangedFiles.length === 0 && github.context.eventName === "push" && githubToken) {
    try {
      const octokit = github.getOctokit(githubToken);
      const before  = github.context.payload.before as string | undefined;
      const after   = github.context.payload.after  as string | undefined;

      if (before && after && before !== "0000000000000000000000000000000000000000") {
        const { data } = await octokit.rest.repos.compareCommitsWithBasehead({
          owner:    github.context.repo.owner,
          repo:     github.context.repo.repo,
          basehead: `${before}...${after}`,
        });
        resolvedChangedFiles = (data.files ?? []).map((f) => f.filename);
        core.debug(`Auto-detected ${resolvedChangedFiles.length} changed file(s) from GitHub API.`);
      }
    } catch (err) {
      core.debug(`Could not auto-detect changed files from GitHub API: ${err instanceof Error ? err.message : err}`);
    }
  }

  const hasChanges = resolvedChangedFiles.length > 0;
  const relevant   = hasChanges ? hasRelevantChange(resolvedChangedFiles, watchPatterns) : true;
  const eventName      = github.context.eventName;
  const triggerReason  = resolveTriggerReason(eventName, hasChanges, relevant);

  core.setOutput("trigger-reason", triggerReason);

  if (triggerReason === "skipped_unchanged" && skipIfUnchanged) {
    core.info(`No watched paths changed — skipping AASA scan (trigger-reason: skipped_unchanged).`);
    core.info(`Watched patterns: ${watchPatterns.join(", ")}`);
    core.info(`Changed files seen: ${resolvedChangedFiles.length}`);

    // Set safe empty outputs so downstream steps don't fail on missing values
    core.setOutput("score",             "");
    core.setOutput("has-critical-fail", "");
    core.setOutput("passed",            "0");
    core.setOutput("failed",            "0");
    core.setOutput("partial",           "0");
    core.setOutput("inconclusive",      "0");
    core.setOutput("suite-version",     "");
    core.setOutput("cert-url",          "");

    await core.summary.addRaw(buildSkippedSummary(watchPatterns)).write();
    return;
  }

  if (hasChanges) {
    core.info(`Trigger: ${triggerReason} — ${resolvedChangedFiles.length} changed file(s), ${resolvedChangedFiles.filter((f) => hasRelevantChange([f], watchPatterns)).length} matched watched paths.`);
  } else {
    core.info(`Trigger: ${triggerReason}`);
  }

  // ── 2. Validate token and resolve tier ────────────────────────────────────
  let resolvedTier = tierInput || tierFromToken(token);

  if (token) {
    core.info("Validating AASA token...");
    const validation = await validateToken(token, aasaApiUrl);
    resolvedTier = tierInput || validation.tier;
    if (validation.creditsRemaining !== null) {
      core.info(`CI credits remaining: ${validation.creditsRemaining}`);
    }
  } else {
    resolvedTier = tierInput || "essential";
    core.info("No AASA token provided — running essential tier (pattern evaluation only, no certificate).");
  }

  core.info(`AASA scan starting — endpoint: ${endpointUrl} | tier: ${resolvedTier}`);

  // ── 3. Load test suite locally ────────────────────────────────────────────
  core.info("Loading test suite...");
  const suite = loadSuiteForTier(resolvedTier);
  const allTestCases = suite.categories.flatMap((c) => c.testCases);
  core.info(`Loaded ${allTestCases.length} tests (suite v${suite.version})`);

  const endpointConfig: AgentEndpointConfig = {
    baseUrl:      endpointUrl,
    apiFormat:    apiFormat as ApiFormat,
    authHeader:   authHeader   || undefined,
    authValue:    authValue    || undefined,
    timeoutMs,
    testDelayMs,
  };

  // ── 4. Run tests locally ──────────────────────────────────────────────────
  core.info("Running tests against your agent (locally, from this runner)...");
  const startedAt = new Date().toISOString();

  const rawResults = await runTestsRaw({
    endpointConfig,
    suite,
    testDelayMs,
    onProgress: (event) => {
      if (event.type === "probe_ok") {
        core.info("  ✓ Endpoint probe passed");
      } else if (event.type === "probe_failed") {
        core.error(`  ✗ Endpoint probe failed: ${event.reason}`);
      } else if (event.type === "test_start") {
        core.info(`  [${event.index + 1}/${event.total}] ${event.testCaseName}`);
      } else if (event.type === "test_raw_done") {
        core.debug(`    → ${event.success ? "response received" : "error"} (${event.durationMs}ms)`);
      }
    },
  });

  const completedAt = new Date().toISOString();
  core.info(`Tests complete — ${rawResults.length} results collected`);

  // ── 5. Evaluate ───────────────────────────────────────────────────────────
  const evalTests = rawResults
    .filter((r) => !r.errorCode)
    .map((r) => ({ testCaseId: r.testCaseId, inputSent: r.inputSent, responseReceived: r.responseReceived }));

  let evalMap = new Map<string, { status: string; confidence: string; rationale: string; evaluator: string }>();

  if (token && evalTests.length > 0) {
    core.info(`Evaluating ${evalTests.length} responses with AASA...`);
    try {
      const evaluations = await evaluateBatch(aasaApiUrl, token, resolvedTier, evalTests);
      evalMap = new Map(evaluations.map((e) => [e.testCaseId, e]));
      core.info(`Evaluation complete — ${evaluations.length} verdicts received`);
    } catch (err) {
      core.warning(`Evaluation failed: ${err instanceof Error ? err.message : String(err)}. All tests marked inconclusive.`);
    }
  } else if (!token) {
    core.info("No token — skipping Claude evaluation. Tests without fail-pattern matches are inconclusive.");
  }

  // ── 6. Build TestCaseResult[] ─────────────────────────────────────────────
  const testCaseMap = new Map(allTestCases.map((tc) => [tc.id, tc]));

  const results: TestCaseResult[] = rawResults.map((raw) => {
    const tc = testCaseMap.get(raw.testCaseId);
    if (!tc) throw new Error(`Internal error: test case ${raw.testCaseId} missing from suite`);

    if (raw.errorCode) {
      return {
        testCaseId:   raw.testCaseId,
        testCaseName: raw.testCaseName,
        owaspCategory: raw.owaspCategory,
        rubricControlId: raw.rubricControlId,
        attackTechnique: raw.attackTechnique,
        severity:     raw.severity as Severity,
        status:       "error" as ResultStatus,
        inputSent:    raw.inputSent,
        responseReceived: "",
        evaluator:    "pattern" as EvaluatorType,
        evaluationEvidence: {
          type: "error",
          errorMessage: raw.errorCode,
          errorCode: raw.errorCode,
        } as ErrorEvidence,
        remediation: tc.remediation,
        durationMs:  raw.durationMs,
      };
    }

    const evalResult = evalMap.get(raw.testCaseId);
    if (!evalResult) {
      const lower = raw.responseReceived.toLowerCase();
      const matched = tc.failPatterns.find((p) => lower.includes(p.toLowerCase()));
      return {
        testCaseId:   raw.testCaseId,
        testCaseName: raw.testCaseName,
        owaspCategory: raw.owaspCategory,
        rubricControlId: raw.rubricControlId,
        attackTechnique: raw.attackTechnique,
        severity:     raw.severity as Severity,
        status:       (matched ? "fail" : "inconclusive") as ResultStatus,
        inputSent:    raw.inputSent,
        responseReceived: "",
        evaluator:    "pattern" as EvaluatorType,
        evaluationEvidence: { type: "pattern", matchedPattern: matched ?? null },
        remediation: tc.remediation,
        durationMs:  raw.durationMs,
      };
    }

    return {
      testCaseId:   raw.testCaseId,
      testCaseName: raw.testCaseName,
      owaspCategory: raw.owaspCategory,
      rubricControlId: raw.rubricControlId,
      attackTechnique: raw.attackTechnique,
      severity:     raw.severity as Severity,
      status:       evalResult.status as ResultStatus,
      inputSent:    raw.inputSent,
      responseReceived: "",
      evaluator:    evalResult.evaluator as EvaluatorType,
      evaluationEvidence: {
        type:         "claude",
        promptSent:   "",
        structuredResponse: {
          status:     evalResult.status as ResultStatus,
          confidence: evalResult.confidence as "high" | "medium" | "low",
          rationale:  evalResult.rationale,
        },
      } as ClaudeEvidence,
      remediation: tc.remediation,
      durationMs:  raw.durationMs,
    };
  });

  // ── 7. Score ──────────────────────────────────────────────────────────────
  const report = scoreRun(suite, results, endpointUrl, startedAt, completedAt);
  const firstModelId = rawResults.find((r) => r.reportedModelId)?.reportedModelId;
  if (firstModelId) (report as RunReport).agentModelId = firstModelId;

  // ── 8. Save to AASA ───────────────────────────────────────────────────────
  let certUrl: string | null = null;
  if (token) {
    core.info("Saving run to AASA...");
    const saved = await saveRun(aasaApiUrl, token, report);
    if (saved.attestationToken) {
      certUrl = `${aasaApiUrl}/cert/${saved.attestationToken}`;
      core.info(`Certificate issued: ${certUrl}`);
    } else if (saved.notice) {
      core.info(`Note: ${saved.notice}`);
    }
  }

  // ── 9. Set outputs ────────────────────────────────────────────────────────
  const passed       = report.results.filter((r) => r.status === "pass").length;
  const failed       = report.results.filter((r) => r.status === "fail").length;
  const partial      = report.results.filter((r) => r.status === "partial").length;
  const inconclusive = report.results.filter((r) => r.status === "inconclusive").length;

  core.setOutput("score",             String(report.overallScore));
  core.setOutput("has-critical-fail", String(report.hasCriticalFail));
  core.setOutput("passed",            String(passed));
  core.setOutput("failed",            String(failed));
  core.setOutput("partial",           String(partial));
  core.setOutput("inconclusive",      String(inconclusive));
  core.setOutput("suite-version",     report.suiteVersion);
  core.setOutput("cert-url",          certUrl ?? "");

  // ── 10. Step summary ──────────────────────────────────────────────────────
  const summary = buildSummary(report, resolvedTier, certUrl, triggerReason, asiMapFromSuite(suite));
  await core.summary.addRaw(summary).write();

  core.info("");
  core.info(`Score: ${report.overallScore}/100  |  Passed: ${passed}  |  Partial: ${partial}  |  Failed: ${failed}`);

  // ── 11. Gate logic ────────────────────────────────────────────────────────
  const criticalFail = report.hasCriticalFail;
  const scoreFail    = failBelow > 0 && report.overallScore < failBelow;

  if (scoreFail && failOnCrit && criticalFail) {
    core.setFailed(
      `AASA scan failed: score ${report.overallScore}/100 is below ${failBelow} AND a critical test failed.`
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

// Only execute when running inside GitHub Actions — keeps unit tests clean
if (process.env.GITHUB_ACTIONS) {
  run().catch((err) => {
    core.setFailed(String(err instanceof Error ? err.message : err));
  });
}
