#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const {
  scanDirectory,
  scanGitStaged,
  scanGitHistory,
  installPreCommitHook,
  buildBaselineObject,
  filterReportByBaseline,
  renderHtmlReport,
  renderSarifReport,
} = require("./engine");

const args = process.argv.slice(2);
if (!args.length || args.includes("-h") || args.includes("--help")) {
  console.log(`SecretShield — DevSecOps Secret & API Key Leak Scanner

Usage:
  node cli.js <directory_or_file> [--json] [--html report.html] [--sarif report.sarif]
  node cli.js --staged [repo_dir] [--json] [--sarif report.sarif]
  node cli.js --git-history [repo_dir] [--commits 25] [--json]
  node cli.js --install-hook [repo_dir]
  node cli.js <dir> --create-baseline .secretshield-baseline.json
  node cli.js <dir> --baseline .secretshield-baseline.json

Exit codes:
  0 = Clean (no new secrets detected)
  2 = Secrets detected (CI/CD gate fail)
  3 = Error`);
  process.exit(0);
}

const isStaged = args.includes("--staged");
const isHistory = args.includes("--git-history");
const isInstallHook = args.includes("--install-hook");
const asJson = args.includes("--json");
const valueFlagIndices = new Set();
function getFlagVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || !args[idx + 1]) return null;
  valueFlagIndices.add(idx);
  valueFlagIndices.add(idx + 1);
  return args[idx + 1];
}
const htmlOut = getFlagVal("--html");
const sarifOut = getFlagVal("--sarif");
const commitsStr = getFlagVal("--commits");
const createBaselineOut = getFlagVal("--create-baseline");
const baselineIn = getFlagVal("--baseline");
const positional = args.filter((a, i) => !valueFlagIndices.has(i) && !a.startsWith("-"));
const target = positional[0] || ((isStaged || isHistory || isInstallHook) ? "." : null);

if (!target) {
  console.error("Error: Missing target directory or file.");
  process.exit(3);
}

try {
  if (isInstallHook) {
    const res = installPreCommitHook(target);
    console.log(`Đã cài đặt Git pre-commit hook tại: ${res.hookPath}`);
    process.exit(0);
  }

  let report = isHistory
    ? scanGitHistory(target, commitsStr ? Number(commitsStr) : 25)
    : isStaged
      ? scanGitStaged(target)
      : scanDirectory(target);

  if (createBaselineOut) {
    const baseObj = buildBaselineObject(report);
    fs.writeFileSync(createBaselineOut, JSON.stringify(baseObj, null, 2) + "\n", "utf8");
    if (!asJson) console.log(`Đã tạo baseline (${baseObj.count} fingerprints): ${createBaselineOut}`);
    process.exit(0);
  }

  if (baselineIn && fs.existsSync(baselineIn)) {
    const baseObj = JSON.parse(fs.readFileSync(baselineIn, "utf8"));
    report = filterReportByBaseline(report, baseObj);
  }

  if (htmlOut) {
    fs.writeFileSync(htmlOut, renderHtmlReport(report), "utf8");
    if (!asJson) console.log(`Đã xuất báo cáo HTML: ${htmlOut}`);
  }
  if (sarifOut) {
    fs.writeFileSync(sarifOut, JSON.stringify(renderSarifReport(report), null, 2), "utf8");
    if (!asJson) console.log(`Đã xuất báo cáo SARIF 2.1.0: ${sarifOut}`);
  }
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\n=== SecretShield Scan: ${report.meta.target} ===`);
    console.log(`Scanned: ${report.meta.scannedFiles} | Status: ${report.summary.status} | Findings: ${report.summary.totalFindings} (CRIT:${report.summary.counts.CRITICAL} HIGH:${report.summary.counts.HIGH} MED:${report.summary.counts.MEDIUM})`);
    if (report.summary.baselinedSuppressed) {
      console.log(`Baselined legacy findings suppressed: ${report.summary.baselinedSuppressed}`);
    }
    for (const f of report.findings) {
      console.log(`  [${f.severity}] ${f.ruleId} | ${f.file}:${f.line} -> ${f.maskedMatch}`);
    }
  }
  process.exit(report.summary.totalFindings > 0 ? 2 : 0);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(3);
}
