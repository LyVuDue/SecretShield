#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const { scanDirectory, renderHtmlReport } = require("./engine");

const args = process.argv.slice(2);
if (!args.length || args.includes("-h") || args.includes("--help")) {
  console.log(`SecretShield — DevSecOps Secret & API Key Leak Scanner

Usage:
  node cli.js <directory_or_file> [--json] [--html report.html]

Exit codes:
  0 = Clean (no secrets detected)
  2 = Secrets detected (CI/CD gate fail)
  3 = Error`);
  process.exit(0);
}

const target = args[0];
const asJson = args.includes("--json");
const htmlIdx = args.indexOf("--html");
const htmlOut = htmlIdx !== -1 ? args[htmlIdx + 1] : null;

try {
  const report = scanDirectory(target);
  if (htmlOut) {
    fs.writeFileSync(htmlOut, renderHtmlReport(report), "utf8");
    if (!asJson) console.log(`Đã xuất báo cáo HTML: ${htmlOut}`);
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
