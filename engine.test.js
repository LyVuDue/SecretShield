"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { execFileSync } = require("node:child_process");
const {
  scanText,
  scanDirectory,
  scanGitHistory,
  installPreCommitHook,
  buildBaselineObject,
  filterReportByBaseline,
  shannonEntropy,
  maskSecret,
  renderHtmlReport,
  renderSarifReport,
} = require("./engine");

test("scans deleted secrets in git commit history, installs pre-commit hook, and filters via baseline fingerprint", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ss-git-"));
  try {
    execFileSync("git", ["-C", tmp, "init", "-b", "main"]);
    execFileSync("git", ["-C", tmp, "config", "user.email", "test@local"]);
    execFileSync("git", ["-C", tmp, "config", "user.name", "Tester"]);

    // Commit 1: accidentally commit AWS key
    fs.writeFileSync(path.join(tmp, "app.js"), 'const k = "AKIAIOSFODNN7EXAMPLE";\n');
    execFileSync("git", ["-C", tmp, "add", "."]);
    execFileSync("git", ["-C", tmp, "commit", "-m", "leak"]);

    // Commit 2: delete the key from HEAD
    fs.writeFileSync(path.join(tmp, "app.js"), "const k = process.env.AWS_KEY;\n");
    execFileSync("git", ["-C", tmp, "add", "."]);
    execFileSync("git", ["-C", tmp, "commit", "-m", "remove leak"]);

    // Current working tree is clean, but git history MUST still catch Commit 1!
    assert.equal(scanDirectory(tmp).summary.totalFindings, 0);
    const hist = scanGitHistory(tmp, 10);
    assert.equal(hist.summary.totalFindings, 1);
    assert.equal(hist.findings[0].ruleId, "SEC-AWS-KEY");
    const histSarif = renderSarifReport(hist);
    assert.equal(histSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "app.js");

    // Baseline suppresses known finding while keeping new ones
    const base = buildBaselineObject(hist);
    const filtered = filterReportByBaseline(hist, base);
    assert.equal(filtered.summary.totalFindings, 0);
    assert.equal(filtered.summary.baselinedSuppressed, 1);

    // Pre-commit hook installation
    const hook = installPreCommitHook(tmp);
    assert.equal(hook.installed, true);
    assert.ok(fs.existsSync(hook.hookPath));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("generates valid SARIF 2.1.0 output and detects Bearer/npm/Discord tokens", () => {
  const sample = [
    'const h = { Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9_abcdef1234567890" };',
    'const npm = "npm_1234567890abcdef1234567890abcdef1234";',
    'const hook = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234567890";',
  ].join("\n");
  const findings = scanText(sample, "ci.js");
  const ids = new Set(findings.map((f) => f.ruleId));
  assert.ok(ids.has("SEC-BEARER-TOKEN"));
  assert.ok(ids.has("SEC-NPM-TOKEN"));
  assert.ok(ids.has("SEC-DISCORD-WEBHOOK"));

  const sarif = renderSarifReport({ findings });
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "SecretShield");
  assert.equal(sarif.runs[0].results.length, findings.length);
});

test("detects AWS, GitHub PAT, DB URI, hardcoded secret, and high-entropy token while respecting ignore", () => {
  const sampleFile = path.join(__dirname, "samples", "vulnerable-app.js");
  const report = scanDirectory(sampleFile);

  assert.equal(report.summary.status, "FAIL");
  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("SEC-AWS-KEY"));
  assert.ok(ruleIds.has("SEC-GITHUB-PAT"));
  assert.ok(ruleIds.has("SEC-DB-URI"));
  assert.ok(ruleIds.has("SEC-HARDCODED-PASS"));
  assert.ok(ruleIds.has("SEC-HIGH-ENTROPY"));

  // Ensure inline secretshield:ignore suppressed the ignored AWS key
  const awsFindings = report.findings.filter((f) => f.ruleId === "SEC-AWS-KEY");
  assert.equal(awsFindings.length, 1);

  // Ensure secrets are masked in output
  for (const f of report.findings) {
    assert.ok(f.maskedMatch.includes("..."), "Secret must be masked");
    assert.ok(!f.maskedMatch.includes("AKIAIOSFODNN7EXAMPLE"));
  }
});

test("detects unquoted secrets in .env files while ignoring placeholders", () => {
  const envContent = [
    "DB_PASS=Sup3rS3cret2026!",
    "JWT_SECRET=9f8e7d6c5b4a3210ZyXwVuTsRqPoNmLk",
    "API_KEY=your_api_key_here",
  ].join("\n");
  const findings = scanText(envContent, ".env");
  assert.ok(findings.length >= 2, `Expected >=2 findings on unquoted .env, got ${findings.length}`);
  assert.ok(findings.every((f) => !f.maskedMatch.includes("your_api_key_here")));
});

test("returns PASS on clean code with placeholders", () => {
  const clean = `
    const apiKey = process.env.API_KEY;
    const password = req.body.password;
    const jwtSecret = config.jwtSecret;
    self.api_secret = settings.API_SECRET
    const masked = "********";
    const placeholder = "your_password_here";
    const host = "127.0.0.1";
  `;
  const findings = scanText(clean, "clean.js");
  assert.equal(findings.length, 0);
});

test("computes Shannon entropy and masks values correctly", () => {
  assert.ok(shannonEntropy("aaaaaaaaaaaaaaaaaaaa") === 0);
  assert.ok(shannonEntropy("aB3$xY9!kL2@mN7#pQ4%") > 4.0);
  assert.equal(maskSecret("123456"), "******");
  assert.ok(maskSecret("AKIAIOSFODNN7EXAMPLE").startsWith("AKIA..."));
});

test("renders HTML report without leaking raw secrets", () => {
  const report = scanDirectory(path.join(__dirname, "samples", "vulnerable-app.js"));
  const html = renderHtmlReport(report);
  assert.ok(html.includes("SecretShield"));
  assert.ok(!html.includes("Sup3rS3cretP@ss"));
});
