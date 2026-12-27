# SecretShield — DevSecOps Secret & API Key Leak Scanner

Công cụ quét rò rỉ khóa bí mật trong mã nguồn, tệp `.env` và `git diff --cached` (pre-commit), kết hợp **15 bộ luật Regex độ chính xác cao** cùng thuật toán **Shannon Entropy**, hỗ trợ xuất chuẩn **SARIF 2.1.0** cho GitHub Code Scanning.

## Tính năng chính
- **15 bộ luật chuyên sâu:** AWS Access Key, PEM Private Key, GitHub PAT, OpenAI/LLM Key, Stripe Key, GCP API Key, Slack Token/Webhook, Telegram Bot Token, Database URI có mật khẩu, JWT, npm Token, Discord Webhook, Azure Storage Connection String, Authorization Bearer Token và mật khẩu/khóa hardcode (cả trong code lẫn `.env` không dấu ngoặc).
- **Shannon Entropy (`>= 3.85`):** Phát hiện chuỗi khóa ngẫu nhiên tùy chỉnh gắn với biến nhạy cảm.
- **Quét Git Staged (`--staged`):** Quét các dòng mới thêm trong `git diff --cached` trước khi commit, tôn trọng `.secretshieldignore` và chú thích `// secretshield:ignore`.
- **Xuất báo cáo SARIF 2.1.0, HTML & JSON:** Tự động che giấu bí mật (`AKIA...MPLE`) để không làm lộ khóa trong báo cáo.

## Cách chạy
- **Web UI:** Nhấp đúp `Mo_SecretShield.cmd` (hoặc chạy `node server.js --open` tại `http://127.0.0.1:4103`).
- **CLI & Pre-commit:**
  ```bash
  node cli.js . --sarif results.sarif --html report.html
  node cli.js --staged .
  node cli.js samples/vulnerable-app.js --json
  ```
- **Kiểm thử tự động:** `node --test`
