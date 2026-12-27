"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { scanText, scanDirectory, shannonEntropy, maskSecret, renderHtmlReport } = require("./engine");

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
    const password = "your_password_here";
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
