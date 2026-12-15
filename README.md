# WAF (ModSecurity v3 & Coraza) + OWASP CRS v4 bảo vệ DVWA

Hệ thống Lab tường lửa ứng dụng web (WAF) chạy song song **ModSecurity v3 (Nginx)** và **Coraza WAF (Caddy/Go)** tích hợp **OWASP Core Rule Set (CRS) v4** để bảo vệ **DVWA** trước 4 nhóm lỗ hổng:
- **SQL Injection (SQLi)** — CRS `942xxx` + Custom Rule `100101`
- **Cross-Site Scripting (XSS)** — CRS `941xxx` + Custom Rule `100201`
- **Local File Inclusion (LFI / Path Traversal)** — CRS `930xxx` / `933xxx` + Custom Rule `100301`
- **OS Command Injection** — CRS `932xxx` + Custom Rules `100401`–`100402`

## Kiến trúc dịch vụ

| Service | Container | Cổng mặc định | Vai trò |
|---|---|---|---|
| `dvwa` | `dvwa-app` | `8081` | DVWA trực tiếp (không có WAF — dùng đối chứng lỗ hổng) |
| `modsec-waf` | `waf-modsecurity` | `8080` | Reverse Proxy **ModSecurity v3 + Nginx + OWASP CRS v4** |
| `coraza-waf` | `waf-coraza` | `8082` | Reverse Proxy **Coraza WAF (Caddy v2) + OWASP CRS v4** |
| `dashboard` | `waf-dashboard` | `8085` | Web Dashboard theo dõi log JSON & kết quả benchmark theo thời gian thực |

## Cấu trúc thư mục

- [docker-compose.yml](docker-compose.yml): Điều phối toàn bộ stack DVWA, ModSecurity, Coraza và Dashboard.
- [.env.example](.env.example) / [.env](.env): Cấu hình cổng, chế độ WAF (`On` / `DetectionOnly` / `Off`) và `PARANOIA_LEVEL` (`1`–`4`).
- [waf/coraza/Dockerfile](waf/coraza/Dockerfile) & [waf/coraza/Caddyfile](waf/coraza/Caddyfile): Build Caddy kèm plugin `coraza-caddy/v2` và `load_owasp_crs`.
- [waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf](waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf): Rule tuning giảm False Positive cho `/login.php`, `/setup.php`, `/vulnerabilities/fi/?page=include.php`, `/vulnerabilities/view_source.php`, và static assets.
- [waf/rules/REQUEST-948-CUSTOM-DVWA-RULES.conf](waf/rules/REQUEST-948-CUSTOM-DVWA-RULES.conf): Bộ custom SecLang rules (`100101`–`100402`) tăng cường bảo vệ 4 lỗ hổng (dùng chung cho cả ModSecurity và Coraza).
- [waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf](waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf): Loại trừ trường `ARGS:user_token` khỏi các rule dễ nhầm lẫn.
- [tests/run_waf_benchmark.py](tests/run_waf_benchmark.py): Script kiểm thử tự động (chỉ dùng thư viện chuẩn Python 3, không cần cài thêm package).
- [dashboard/server.py](dashboard/server.py): Backend + UI Dashboard đọc log JSON từ `logs/modsec/audit.log` và `logs/coraza/audit.log`.

## Hướng dẫn triển khai nhanh (Linux / Ubuntu VM có Docker)

1. **Khởi động toàn bộ hệ thống:**
   ```bash
   chmod +x scripts/*.sh
   ./scripts/start.sh
   ```
   *(Hoặc chạy trực tiếp `docker compose up -d --build`.)*

2. **Chạy kiểm thử tự động (SQLi, XSS, LFI, Command Injection + kiểm tra False Positive):**
   ```bash
   python3 tests/run_waf_benchmark.py
   ```
   Script sẽ tự động tạo DB DVWA (`/setup.php`), đăng nhập (`admin`/`password`), chuyển security level về `low`, bắn 20 test case (4 traffic hợp lệ + 16 payload tấn công) qua cả 3 cổng (`8081` Direct, `8080` ModSecurity, `8082` Coraza), in bảng so sánh ra terminal và lưu kết quả vào `reports/latest_benchmark.json`.

3. **Mở Dashboard theo dõi log tấn công & Benchmark:**
   Truy cập `http://localhost:8085` (hoặc `http://<IP-VM>:8085`):
   - Tab **Nhật ký tấn công**: Lọc theo Engine (`ModSecurity` / `Coraza`), nhóm lỗ hổng, trạng thái (`BLOCKED` / `DETECTED`), click từng dòng để xem chi tiết Rule ID, Anomaly Score và payload khớp rule.
   - Tab **So sánh Benchmark**: Hiển thị ma trận đối chiếu trực tiếp DVWA vs ModSecurity vs Coraza từ `reports/latest_benchmark.json`.

4. **Chuyển chế độ `DetectionOnly` hoặc tăng `PARANOIA_LEVEL`:**
   ```bash
   # Bật chế độ chỉ ghi log không chặn (để demo attack lọt qua nhưng vẫn có alert)
   ./scripts/switch-mode.sh DetectionOnly 1

   # Bật lại chế độ chặn chủ động với Paranoia Level 2
   ./scripts/switch-mode.sh On 2
   ```

## Kiểm thử unit & mô phỏng local (không cần Docker)

```bash
python -m unittest discover -s tests -p "test_*_unit.py" -v
```

Nếu muốn xem trước giao diện Dashboard khi chưa chạy Docker:
```bash
python dashboard/server.py
```
Sau đó mở `http://localhost:8085` và bật **Chế độ Demo mẫu** ở góc trên bên phải.
