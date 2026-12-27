"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { scanText, scanDirectory, summarizeReport, renderHtmlReport } = require("./engine");

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 4103);

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function readBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) { reject(new Error("Payload too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, `http://${HOST}:${PORT}`);
    if (req.method === "GET" && u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
    }
    if (req.method === "GET" && u.pathname === "/api/demo") {
      const content = fs.readFileSync(path.join(__dirname, "samples", "vulnerable-app.js"), "utf8");
      return sendJson(res, 200, { filename: "samples/vulnerable-app.js", content });
    }
    if (req.method === "POST" && u.pathname === "/api/scan-text") {
      const body = JSON.parse(await readBody(req));
      const findings = scanText(body.code || "", body.filename || "pasted-code.js");
      return sendJson(res, 200, summarizeReport(body.filename || "pasted-code.js", 1, 0, findings));
    }
    if (req.method === "POST" && u.pathname === "/api/scan-dir") {
      const body = JSON.parse(await readBody(req));
      if (!body.path || !String(body.path).trim()) return sendJson(res, 400, { error: "Vui lòng nhập đường dẫn thư mục." });
      return sendJson(res, 200, scanDirectory(String(body.path).trim()));
    }
    if (req.method === "POST" && u.pathname === "/api/export-html") {
      const body = JSON.parse(await readBody(req));
      const html = renderHtmlReport(body.report);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Disposition": 'attachment; filename="SecretShield-Report.html"',
      });
      return res.end(html);
    }
    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 400, { error: err.message });
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => console.log(`SecretShield DevSecOps running at http://${HOST}:${PORT}`));
}

module.exports = { server };
