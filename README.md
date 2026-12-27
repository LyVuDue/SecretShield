# SecretShield — DevSecOps Secret & API Key Leak Scanner

[![SecretShield Scan](https://github.com/LyVuDue/SecretShield/actions/workflows/secretshield.yml/badge.svg)](https://github.com/LyVuDue/SecretShield/actions/workflows/secretshield.yml)

Công cụ quét rò rỉ khóa bí mật trong mã nguồn, tệp `.env`, `git diff --cached` (pre-commit) và **lịch sử Git (`git log -p`)**, kết hợp **15 bộ luật Regex** cùng **Shannon Entropy**, quản lý nợ kỹ thuật bằng **SHA-256 Baseline Fingerprinting** và xuất chuẩn **SARIF 2.1.0**.

![SecretShield Architecture](docs/architecture.drawio.png)

## Tính năng chính
- **Quét 3 tầng mã nguồn:** Thư mục hiện tại, `git diff --cached` (`--staged`), và lịch sử commit đã xóa (`--git-history` / `git log -p`).
- **Tự động cài đặt Git Hook (`--install-hook`):** Gắn trực tiếp chốt chặn vào `.git/hooks/pre-commit` để ngăn lập trình viên commit nhầm khóa bí mật.
- **Baseline Fingerprinting (`--create-baseline` / `--baseline`):** Băm SHA-256 các phát hiện cũ đã rà soát để CI/CD chỉ chặn rò rỉ *mới phát sinh*.
- **15 bộ luật + Shannon Entropy (`>= 3.85`) + Xuất SARIF 2.1.0:** Hỗ trợ GitHub Code Scanning và tự động che giấu bí mật (`AKIA...MPLE`).

## Cách chạy
- **Web UI:** Nhấp đúp `Mo_SecretShield.cmd` (hoặc `node server.js --open` tại `http://127.0.0.1:4103`).
- **CLI & DevSecOps:**
  ```bash
  node cli.js --install-hook .
  node cli.js --git-history . --commits 50
  node cli.js . --create-baseline .secretshield-baseline.json
  node cli.js . --baseline .secretshield-baseline.json --sarif results.sarif
  ```
- **Kiểm thử tự động:** `node --test`
