# SecretShield — DevSecOps Secret & API Key Leak Scanner

Công cụ quét rò rỉ thông tin nhạy cảm (API Key, Access Token, Private Key, Database URI, mật khẩu hardcode) trong mã nguồn và tệp cấu hình, tích hợp sẵn **Shannon Entropy** và quy trình **GitHub Actions CI/CD**.

## Tính năng chính
- **11 bộ luật nhận diện chuyên sâu:** AWS Access Key, PEM Private Key, GitHub PAT, OpenAI/LLM Key, Stripe Key, GCP API Key, Slack Token/Webhook, Telegram Bot Token, Database URI có mật khẩu, JWT, mật khẩu hardcode.
- **Phát hiện Entropy cao (Shannon Entropy >= 3.85):** Tự động bắt các chuỗi bí mật tùy chỉnh mà regex thông thường dễ bỏ sót.
- **Tự động che giấu (Secret Masking):** Báo cáo chỉ hiển thị 4 ký tự đầu/cuối (`AKIA...MPLE`), không làm lộ lại bí mật.
- **Cơ chế loại trừ linh hoạt:** Hỗ trợ tệp `.secretshieldignore` và chú thích nội tuyến `// secretshield:ignore`.
- **Sẵn sàng CI/CD:** Kèm mẫu `.github/workflows/secretshield.yml` (exit code `2` để chặn Merge PR khi phát hiện rò rỉ).

## Cách chạy
- **Giao diện Web:** Nhấp đúp `Mo_SecretShield.cmd` hoặc chạy `node server.js` rồi mở `http://127.0.0.1:4103`.
- **Dòng lệnh (CLI):**
  ```bash
  node cli.js samples/vulnerable-app.js
  node cli.js . --html report.html
  node cli.js . --json
  ```
- **Kiểm thử tự động:** `node --test`
