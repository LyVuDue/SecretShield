#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const { scanDirectory, scanGitStaged, renderHtmlReport, renderSarifReport } = require("./engine");

const args = process.argv.slice(2);
if (!args.length || args.includes("-h") || args.includes("--help")) {
  console.log(`SecretShield — DevSecOps Secret & API Key Leak Scanner

Usage:
  node cli.js <directory_or_file> [--json] [--html report.html] [--sarif report.sarif]
  node cli.js --staged [repo_dir] [--json] [--sarif report.sarif]

Exit codes:
  0 = Clean (no secrets detected)
  2 = Secrets detected (CI/CD gate fail)
  3 = Error`);
  process.exit(0);
}

const isStaged = args.includes("--staged");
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
const positional = args.filter((a, i) => !valueFlagIndices.has(i) && !a.startsWith("-"));
const target = positional[0] || (isStaged ? "." : null);

if (!target) {
  console.error("Error: Missing target directory or file.");
  process.exit(3);
}

try {
  const report = isStaged ? scanGitStaged(target) : scanDirectory(target);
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
    console.log(`Files scanned: ${report.meta.scannedFiles} (skipped: ${report.meta.skippedFiles})`);
    console.log(`Status: ${report.summary.status} | Findings: ${report.summary.totalFindings} (CRIT:${report.summary.counts.CRITICAL} HIGH:${report.summary.counts.HIGH} MED:${report.summary.counts.MEDIUM})`);
    for (const f of report.findings) {
      console.log(`  [${f.severity}] ${f.ruleId} | ${f.file}:${f.line} -> ${f.maskedMatch}`);
    }
  }
  process.exit(report.summary.totalFindings > 0 ? 2 : 0);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(3);
}
