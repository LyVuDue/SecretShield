"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

/**
 * SecretShield — DevSecOps Secret & API Key Leak Scanner
 * Combines curated high-signal regex detectors + Shannon entropy heuristics.
 * Zero external dependencies.
 */

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", ".next", ".venv", "venv",
  "__pycache__", "coverage", ".idea", ".vscode", ".agents", ".cache", "out", "rendercv_output", "vendor", "target",
]);

const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
  ".tar", ".7z", ".rar", ".exe", ".dll", ".so", ".bin", ".woff", ".woff2",
  ".ttf", ".mp3", ".mp4", ".mov", ".docx", ".xlsx", ".pptx", ".pkt",
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB per text file

const RULES = [
  {
    id: "SEC-AWS-KEY",
    severity: "CRITICAL",
    title: "AWS Access Key ID",
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    remediation: "Thu hồi ngay Access Key trên AWS IAM Console, kiểm tra CloudTrail và chuyển sang IAM Role / OIDC.",
  },
  {
    id: "SEC-PRIVATE-KEY",
    severity: "CRITICAL",
    title: "Private Cryptographic Key (PEM)",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    remediation: "Xóa khóa bí mật khỏi mã nguồn và git history (git filter-repo), tạo cặp khóa mới ngay lập tức.",
  },
  {
    id: "SEC-GITHUB-PAT",
    severity: "CRITICAL",
    title: "GitHub Personal Access Token",
    regex: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82}|gho_[A-Za-z0-9]{36})\b/g,
    remediation: "Thu hồi token tại GitHub Settings → Developer settings → Personal access tokens và dùng GitHub Secrets.",
  },
  {
    id: "SEC-OPENAI-KEY",
    severity: "CRITICAL",
    title: "OpenAI / LLM API Key",
    regex: /\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{24,64})\b/g,
    remediation: "Rotate API key trên trang quản trị nhà cung cấp, nạp qua biến môi trường (.env không commit).",
  },
  {
    id: "SEC-STRIPE-KEY",
    severity: "CRITICAL",
    title: "Stripe Secret / Restricted Key",
    regex: /\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,})\b/g,
    remediation: "Roll key ngay trong Stripe Dashboard và chỉ lưu trên secret manager của server backend.",
  },
  {
    id: "SEC-GCP-KEY",
    severity: "HIGH",
    title: "Google Cloud / Firebase API Key",
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    remediation: "Giới hạn API key theo HTTP Referrer/IP hoặc thu hồi và tạo khóa mới trong Google Cloud Console.",
  },
  {
    id: "SEC-SLACK-TOKEN",
    severity: "HIGH",
    title: "Slack Bot / User Token or Webhook",
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{10,48}|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)\b/g,
    remediation: "Thu hồi token/webhook tại Slack App Dashboard và di chuyển sang biến môi trường CI/CD.",
  },
  {
    id: "SEC-TELEGRAM-BOT",
    severity: "HIGH",
    title: "Telegram Bot API Token",
    regex: /\b\d{8,11}:[A-Za-z0-9_-]{35}\b/g,
    remediation: "Dùng /revoke trên @BotFather để cấp lại token mới và lưu vào biến môi trường.",
  },
  {
    id: "SEC-DB-URI",
    severity: "CRITICAL",
    title: "Database Connection URI with Credentials",
    regex: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^:\s"']+:[^@\s"']{4,}@[^\s"']+/gi,
    remediation: "Tách mật khẩu khỏi chuỗi kết nối, đổi mật khẩu CSDL và dùng Secrets Manager / Vault.",
  },
  {
    id: "SEC-JWT",
    severity: "MEDIUM",
    title: "Hardcoded JSON Web Token (JWT)",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    remediation: "Không hardcode JWT trong mã nguồn hoặc test fixture thật; sử dụng token sinh động lúc chạy.",
  },
  {
    id: "SEC-NPM-TOKEN",
    severity: "CRITICAL",
    title: "npm Access / Publish Token",
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
    remediation: "Thu hồi token trên npmjs.com và lưu vào GitHub Actions Secrets.",
  },
  {
    id: "SEC-DISCORD-WEBHOOK",
    severity: "HIGH",
    title: "Discord Webhook URL",
    regex: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{30,}/g,
    remediation: "Xóa và tạo lại Webhook trong Discord Server Settings, nạp qua biến môi trường.",
  },
  {
    id: "SEC-AZURE-CONNSTR",
    severity: "CRITICAL",
    title: "Azure Storage Connection String (AccountKey)",
    regex: /DefaultEndpointsProtocol=https;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{20,}/g,
    remediation: "Rotate Storage Account Key trên Azure Portal và chuyển sang Managed Identity.",
  },
  {
    id: "SEC-BEARER-TOKEN",
    severity: "HIGH",
    title: "Hardcoded Authorization Bearer Token",
    regex: /Authorization["']?\s*[:=]\s*["']Bearer\s+([A-Za-z0-9._-]{24,})["']/gi,
    captureGroup: 1,
    remediation: "Không hardcode Bearer token trong header; nạp động từ secret store lúc runtime.",
  },
  {
    id: "SEC-HARDCODED-PASS",
    severity: "HIGH",
    title: "Hardcoded Password / Secret Assignment",
    regex: /\b(?:password|passwd|pwd|db[_-]?pass(?:word)?|secret[_-]?key|jwt[_-]?secret|api[_-]?secret)\s*[:=]\s*(?:["']([^"'\s]{8,64})["']|([^\s"'#;,()]{8,64}))/gi,
    captureGroups: [1, 2],
    remediation: "Thay thế giá trị hardcode bằng process.env.* và kiểm tra tệp .gitignore.",
  },
];

const ENTROPY_ASSIGN_RE = /\b([A-Za-z0-9_]*(?:key|secret|token|auth|credential|passwd|password)[A-Za-z0-9_]*)\s*[:=]\s*(?:["']([A-Za-z0-9+/=_-]{20,120})["']|([A-Za-z0-9+/=_-]{20,120})(?=\s|$|#))/gi;
const PLACEHOLDER_RE = /^(?:\*+|changeme|your[_-]|example|dummy|placeholder|test|xxx+|000+|123456|replace[_-]|<[^>]+>|\$\{[^}]+\}|process\.env\.|os\.environ|undefined|null|true|false)/i;

function isUnquotedCodeRef(line, val) {
  if (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(val)) return true;
  if (/^\s*(?:const|let|var|return)\b/.test(line)) return true;
  if (/[;,]\s*$/.test(line.trim())) return true;
  return false;
}

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = Object.create(null);
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let ent = 0;
  const len = str.length;
  for (const ch in freq) {
    const p = freq[ch] / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function maskSecret(val) {
  const s = String(val || "");
  if (s.length <= 8) return "*".repeat(s.length);
  return `${s.slice(0, 4)}...${s.slice(-4)} (len=${s.length})`;
}

function loadIgnorePatterns(rootDir) {
  const ignoreFile = path.join(rootDir, ".secretshieldignore");
  if (!fs.existsSync(ignoreFile)) return [];
  return fs
    .readFileSync(ignoreFile, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim().replace(/\\/g, "/").replace(/\/+$/, ""))
    .filter((l) => l && !l.startsWith("#"));
}

function matchesIgnore(relPath, patterns) {
  const norm = String(relPath || "").replace(/\\/g, "/");
  const base = path.posix.basename(norm);
  return patterns.some((p) => {
    if (p.startsWith("*.")) return base.toLowerCase().endsWith(p.slice(1).toLowerCase());
    return norm === p || base === p || norm.startsWith(p + "/") || norm.includes(p);
  });
}

function scanText(content, filePath = "inline-snippet.txt") {
  const findings = [];
  const lines = String(content || "").replace(/\r\n/g, "\n").split("\n");
  const seenLineRule = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || /secretshield:ignore/i.test(line)) continue;

    // 1. Curated Regex Rules
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(line)) !== null) {
        let raw;
        if (rule.captureGroups) {
          const quoted = match[rule.captureGroups[0]];
          const unquoted = match[rule.captureGroups[1]];
          if (!quoted && unquoted && isUnquotedCodeRef(line, unquoted)) continue;
          raw = quoted || unquoted;
        } else {
          raw = rule.captureGroup ? match[rule.captureGroup] : match[0];
        }
        if (!raw || PLACEHOLDER_RE.test(raw)) continue;
        const key = `${i + 1}:${rule.id}:${raw}`;
        if (seenLineRule.has(key)) continue;
        seenLineRule.add(key);

        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          file: filePath,
          line: i + 1,
          maskedMatch: maskSecret(raw),
          entropy: Number(shannonEntropy(raw).toFixed(2)),
          remediation: rule.remediation,
        });
      }
    }

    // 2. High-Entropy Secret Heuristic
    ENTROPY_ASSIGN_RE.lastIndex = 0;
    let em;
    while ((em = ENTROPY_ASSIGN_RE.exec(line)) !== null) {
      const varName = em[1];
      if (!em[2] && em[3] && isUnquotedCodeRef(line, em[3])) continue;
      const val = em[2] || em[3];
      if (!val || PLACEHOLDER_RE.test(val)) continue;
      const ent = shannonEntropy(val);
      if (ent < 3.85) continue;
      // Avoid duplicating if a specific rule already flagged this line + value
      const alreadyFlagged = findings.some((f) => f.line === i + 1 && f.maskedMatch === maskSecret(val));
      if (alreadyFlagged) continue;

      findings.push({
        ruleId: "SEC-HIGH-ENTROPY",
        severity: "MEDIUM",
        title: `High-Entropy Secret Candidate (${varName})`,
        file: filePath,
        line: i + 1,
        maskedMatch: maskSecret(val),
        entropy: Number(ent.toFixed(2)),
        remediation: "Xác minh xem chuỗi có phải bí mật thật không; nếu đúng hãy chuyển sang biến môi trường hoặc thêm '// secretshield:ignore' nếu là dữ liệu giả lập.",
      });
    }
  }

  return findings;
}

function summarizeReport(target, scannedFiles, skippedFiles, findings) {
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || a.file.localeCompare(b.file) || a.line - b.line);
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const riskScore = Math.min(100, counts.CRITICAL * 35 + counts.HIGH * 20 + counts.MEDIUM * 10 + counts.LOW * 5);
  return {
    meta: {
      target,
      scannedFiles,
      skippedFiles,
      scannedAt: new Date().toISOString(),
    },
    summary: {
      totalFindings: findings.length,
      counts,
      riskScore,
      status: findings.length === 0 ? "PASS" : "FAIL",
    },
    findings,
  };
}

function scanDirectory(targetPath) {
  const root = path.resolve(targetPath);
  if (!fs.existsSync(root)) throw new Error(`Đường dẫn không tồn tại: ${root}`);
  const stat = fs.statSync(root);

  if (stat.isFile()) {
    const content = fs.readFileSync(root, "utf8");
    return summarizeReport(root, 1, 0, scanText(content, path.basename(root)));
  }

  const ignorePatterns = loadIgnorePatterns(root);
  const findings = [];
  let scannedFiles = 0;
  let skippedFiles = 0;

  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      skippedFiles++;
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (matchesIgnore(rel, ignorePatterns)) {
        skippedFiles++;
        continue;
      }
      if (entry.isSymbolicLink()) {
        skippedFiles++;
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) {
          skippedFiles++;
          continue;
        }
        stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      if (BINARY_EXTS.has(ext)) {
        skippedFiles++;
        continue;
      }
      try {
        const st = fs.statSync(full);
        if (st.size > MAX_FILE_BYTES) {
          skippedFiles++;
          continue;
        }
        const buf = fs.readFileSync(full);
        if (buf.includes(0)) { // binary NUL check
          skippedFiles++;
          continue;
        }
        scannedFiles++;
        findings.push(...scanText(buf.toString("utf8"), rel));
      } catch {
        skippedFiles++;
      }
    }
  }

  return summarizeReport(root, scannedFiles, skippedFiles, findings);
}

function renderHtmlReport(report) {
  const esc = (s) => String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = report.findings
    .map(
      (f) => `<tr><td><strong>${esc(f.severity)}</strong></td><td>${esc(f.ruleId)}</td>
      <td><code>${esc(f.file)}:${f.line}</code></td>
      <td><strong>${esc(f.title)}</strong><br><code>${esc(f.maskedMatch)}</code> (Entropy: ${f.entropy})</td>
      <td>${esc(f.remediation)}</td></tr>`
    )
    .join("");
  return `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>SecretShield DevSecOps Report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:1120px;margin:24px auto;padding:0 16px;color:#0f172a}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:14px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;vertical-align:top}th{background:#0f172a;color:#fff}</style></head><body>
<h1>SecretShield — Báo Cáo Quét Rò Rỉ Bí Mật Mã Nguồn (DevSecOps)</h1>
<p>Mục tiêu: <code>${esc(report.meta.target)}</code> | Thời điểm: ${esc(report.meta.scannedAt)} | Tệp đã quét: ${report.meta.scannedFiles} | Trạng thái: <strong>${report.summary.status}</strong> (${report.summary.totalFindings} phát hiện, Risk: ${report.summary.riskScore}/100)</p>
<table><thead><tr><th>Mức độ</th><th>Rule</th><th>Vị trí</th><th>Phát hiện (Đã che giấu)</th><th>Khuyến nghị xử lý</th></tr></thead><tbody>${rows || '<tr><td colspan="5">Không phát hiện bí mật bị rò rỉ.</td></tr>'}</tbody></table>
</body></html>`;
}

function scanGitStaged(repoDir = process.cwd()) {
  const root = path.resolve(repoDir);
  const ignorePatterns = loadIgnorePatterns(root);
  let diff = "";
  try {
    diff = execFileSync("git", ["-C", root, "diff", "--cached", "-U0", "--no-color"], { encoding: "utf8", maxBuffer: 5 * 1024 * 1024 });
  } catch (err) {
    throw new Error(`Không thể đọc git staged diff tại ${root}: ${err.message}`);
  }
  const findings = [];
  let currentFile = "staged-diff";
  let skipCurrentFile = false;
  let currentLine = 0;
  let scannedFiles = new Set();

  for (const rawLine of diff.split(/\r?\n/)) {
    if (rawLine.startsWith("+++ b/")) {
      currentFile = rawLine.slice(6).trim();
      skipCurrentFile = matchesIgnore(currentFile, ignorePatterns);
      if (!skipCurrentFile) scannedFiles.add(currentFile);
      continue;
    }
    const hunk = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
    if (hunk) {
      currentLine = Number(hunk[1]) - 1;
      continue;
    }
    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      currentLine++;
      if (skipCurrentFile) continue;
      const addedText = rawLine.slice(1);
      for (const f of scanText(addedText, currentFile)) {
        f.line = currentLine;
        findings.push(f);
      }
    }
  }
  return summarizeReport(`${root} (git staged)`, scannedFiles.size, 0, findings);
}

function renderSarifReport(report) {
  const sevMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" };
  const ruleMap = new Map();
  for (const r of RULES) {
    ruleMap.set(r.id, {
      id: r.id,
      name: r.title,
      shortDescription: { text: r.title },
      help: { text: r.remediation },
      defaultConfiguration: { level: sevMap[r.severity] || "warning" },
    });
  }
  ruleMap.set("SEC-HIGH-ENTROPY", {
    id: "SEC-HIGH-ENTROPY",
    name: "High-Entropy Secret Candidate",
    shortDescription: { text: "High-entropy secret assigned to sensitive variable" },
    defaultConfiguration: { level: "warning" },
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SecretShield",
            version: "2.0.0",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: (report.findings || []).map((f) => {
          const cleanUri = String(f.file || "unknown").split("@")[0].replace(/\\/g, "/");
          const commitSuffix = f.commit ? ` [commit ${f.commit}]` : "";
          return {
            ruleId: f.ruleId,
            level: sevMap[f.severity] || "warning",
            message: { text: `${f.title}: ${f.maskedMatch} (entropy=${f.entropy})${commitSuffix}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: cleanUri },
                  region: { startLine: Math.max(1, Number(f.line || 1)) },
                },
              },
            ],
          };
        }),
      },
    ],
  };
}

function computeFindingFingerprint(f) {
  return crypto
    .createHash("sha256")
    .update(`${f.ruleId}|${f.file}|${f.maskedMatch}`)
    .digest("hex")
    .slice(0, 32);
}

function buildBaselineObject(report) {
  const fingerprints = {};
  for (const f of report.findings || []) {
    fingerprints[computeFindingFingerprint(f)] = {
      ruleId: f.ruleId,
      file: f.file,
      line: f.line,
    };
  }
  return {
    version: 1,
    createdAt: new Date().toISOString(),
    count: Object.keys(fingerprints).length,
    fingerprints,
  };
}

function filterReportByBaseline(report, baselineObj) {
  const known = (baselineObj && baselineObj.fingerprints) || {};
  const kept = (report.findings || []).filter((f) => !(computeFindingFingerprint(f) in known));
  const suppressedCount = (report.findings || []).length - kept.length;
  const next = summarizeReport(report.meta.target, report.meta.scannedFiles, report.meta.skippedFiles, kept);
  next.summary.baselinedSuppressed = suppressedCount;
  return next;
}

function scanGitHistory(repoDir = process.cwd(), maxCommits = 25) {
  const root = path.resolve(repoDir);
  const ignorePatterns = loadIgnorePatterns(root);
  const limit = Math.max(1, Math.min(200, Number(maxCommits) || 25));
  let logPatch = "";
  try {
    logPatch = execFileSync("git", ["-C", root, "log", "-p", `-n`, String(limit), "-U0", "--no-color"], {
      encoding: "utf8",
      maxBuffer: 12 * 1024 * 1024,
    });
  } catch (err) {
    throw new Error(`Không thể đọc lịch sử Git tại ${root}: ${err.message}`);
  }

  const findings = [];
  const seen = new Set();
  let currentCommit = "HEAD";
  let currentFile = "git-history";
  let skipFile = false;
  let currentLine = 0;
  let commitsScanned = 0;

  for (const rawLine of logPatch.split(/\r?\n/)) {
    const cm = rawLine.match(/^commit\s+([0-9a-f]{40})/i);
    if (cm) {
      currentCommit = cm[1].slice(0, 8);
      commitsScanned++;
      continue;
    }
    if (rawLine.startsWith("+++ b/")) {
      currentFile = rawLine.slice(6).trim();
      skipFile = matchesIgnore(currentFile, ignorePatterns);
      continue;
    }
    const hunk = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
    if (hunk) {
      currentLine = Number(hunk[1]) - 1;
      continue;
    }
    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      currentLine++;
      if (skipFile) continue;
      for (const f of scanText(rawLine.slice(1), `${currentFile}@${currentCommit}`)) {
        f.line = currentLine;
        f.commit = currentCommit;
        const fp = computeFindingFingerprint(f);
        if (seen.has(fp)) continue;
        seen.add(fp);
        findings.push(f);
      }
    }
  }
  return summarizeReport(`${root} (git history: ${commitsScanned} commits)`, commitsScanned, 0, findings);
}

function installPreCommitHook(repoDir = process.cwd()) {
  const startDir = path.resolve(repoDir);
  let gitDir = "";
  try {
    const resolved = execFileSync("git", ["-C", startDir, "rev-parse", "--git-dir"], { encoding: "utf8" }).trim();
    gitDir = path.resolve(startDir, resolved);
  } catch {
    throw new Error(`Thư mục không nằm trong kho Git hợp lệ: ${startDir}`);
  }
  const hooksDir = path.join(gitDir, "hooks");
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, "pre-commit");
  const cliAbs = path.join(__dirname, "cli.js").replace(/\\/g, "/");
  const script = [
    "#!/bin/sh",
    "# Managed by SecretShield DevSecOps Pre-commit Guard",
    `node "${cliAbs}" --staged .`,
    "status=$?",
    "if [ $status -ne 0 ]; then",
    '  echo "[SecretShield] Commit blocked: detected secret leak in staged changes!"',
    "  exit 1",
    "fi",
    "exit 0",
    "",
  ].join("\n");
  fs.writeFileSync(hookPath, script, { mode: 0o755 });
  return { installed: true, hookPath };
}

module.exports = {
  scanText,
  scanDirectory,
  scanGitStaged,
  scanGitHistory,
  installPreCommitHook,
  computeFindingFingerprint,
  buildBaselineObject,
  filterReportByBaseline,
  shannonEntropy,
  maskSecret,
  summarizeReport,
  renderHtmlReport,
  renderSarifReport,
};
