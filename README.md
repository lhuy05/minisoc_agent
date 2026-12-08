# Mini-SOC AI Agent

Hệ thống Mini-SOC tự động theo dõi cảnh báo từ **Wazuh** (`alerts.json`), thu thập ngữ cảnh bằng Python, gửi cho **AI Agent** phân tích và thông báo qua **Telegram**. Alert từ Wazuh level 12 trở lên có IP mục tiêu hợp lệ và không nằm trong whitelist sẽ được tự động block bằng `nftables`; admin vẫn có thể unblock qua Telegram. Với cảnh báo có bằng chứng về tiến trình độc hại, Telegram có thể đưa nút dừng tiến trình hoặc xóa thư mục để admin xem xét — không tự động xóa.

---

## Kiến trúc & Luồng hoạt động

```text
[Wazuh alerts.json]
       │ (1. Tail realtime & lọc level >= min_level, dedup alert_id 60s)
       ▼
    main.py
       │ (2. Python áp dụng cooldown theo IP + nhóm alert và gọi AI)
       ▼
    tools.py (whitelist, log, SSH read-only)
       │ (3. Agent chủ động tra cứu; Python xác minh whitelist/IP trước khi block)
       ▼
  llm_client.py
       │ (4. Xuất kết quả)
       ▼
   notifier.py (Console + agent_detail.log + Telegram báo kết quả block)
       │ (5. Admin bấm nút hoặc nhắn tin trên Telegram)
       ▼
  responder.py (nftables, thao tác tiến trình/thư mục có xác nhận + agent_actions.log)
```

---

## Cấu trúc thư mục

| File | Vai trò |
| :--- | :--- |
| `main.py` | Theo dõi `alerts.json`, lọc/deduplicate alert và tự block khi thỏa policy `auto_block`. |
| `tools.py` | Công cụ kiểm tra whitelist/log, chạy lệnh điều tra chỉ đọc và thực hiện thao tác ứng phó được admin xác nhận trên agent qua SSH. |
| `llm_client.py` | Trích xuất IP nguồn/đích, cung cấp vòng function-calling tối đa 10 lần gọi tool chỉ đọc cho mỗi lượt, phân tích alert (`run_agent`) và xử lý câu hỏi/yêu cầu tự nhiên từ admin qua Telegram (`handle_admin_query`). LLM không có tool thực thi block; mọi quyết định block/unblock đều qua Python và `nftables`. |
| `notifier.py` | In cảnh báo ra console, ghi log chi tiết JSON (`agent_detail.log`) và gửi thông báo kèm nút bấm tương tác về Telegram. |
| `responder.py` | Lắng nghe lệnh Telegram, thực thi block/unblock IP và thao tác tiến trình/thư mục đã được admin xác nhận; ghi log hành động (`agent_actions.log`). |
| `config_loader.py` | Đọc `config.yaml` và tự động nạp các secret từ file `.env` / biến môi trường. |
| `config.yaml` | Cấu hình Wazuh, LLM, whitelist, đường dẫn log và `nftables`. |
| `.env.example` | File mẫu chứa các biến môi trường bí mật. |
| `requirements.txt` | Danh sách thư viện Python cần thiết. |

---

## Yêu cầu hệ thống

- Hệ điều hành Linux (Gateway/Server chạy Wazuh Manager, có lệnh `nft` của `nftables`).
- Python 3.10+.
- Quyền đọc file `/var/ossec/logs/alerts/alerts.json`, quyền ghi `/var/log/mini-soc/`, và quyền chạy `nft` (thường chạy dưới quyền `root` hoặc user có `CAP_NET_ADMIN`).
- Token Telegram Bot và chat ID nếu muốn nhận cảnh báo hoặc điều khiển qua Telegram.
- Tài khoản/endpoint DeepSeek tương thích OpenAI được cấu hình trong `llm.base_url`.

---

## Cài đặt & Cấu hình

### 1. Cài đặt thư viện Python
```bash
pip install -r requirements.txt
```

### 2. Tạo file `.env` từ mẫu
```bash
cp .env.example .env
```
Mở `.env` và điền thông tin thật của bạn (file `.env` đã được thêm vào `.gitignore` để tránh lộ key khi đẩy lên GitHub):
```env
DEEPSEEK_API_KEY=your_deepseek_api_key_here
TELEGRAM_BOT_TOKEN=your_telegram_bot_token_here
TELEGRAM_CHAT_ID=your_telegram_chat_id_here
```

### 3. Kiểm tra `config.yaml`
Chỉnh sửa các thông số phù hợp với hệ thống của bạn trong `config.yaml`:
- `wazuh.alerts_file`: Đường dẫn file `alerts.json` của Wazuh (mặc định `/var/ossec/logs/alerts/alerts.json`).
- `wazuh.min_level`: Ngưỡng level tối thiểu để xử lý alert (mặc định `10`).
- `wazuh.lookback_minutes`: Số phút nhìn lại lịch sử alert cho cùng một IP (mặc định `10`).
- `wazuh.cooldown_seconds`: Gộp alert cùng IP và cùng nhóm sự kiện trong khoảng thời gian này; nhóm sự kiện mới hoặc alert có level cao hơn vẫn được xử lý để không bỏ sót hành vi mới/escalation (mặc định `300`).
- `llm`: `base_url`, `model`, `max_tokens`, `temperature` (hỗ trợ DeepSeek hoặc bất kỳ endpoint tương thích OpenAI nào).
- `auto_block.enabled`: Bật/tắt tự động block. Khi bật, chỉ alert thỏa ngưỡng, AI đề xuất block, IP hợp lệ và whitelist đã được xác minh mới tự động block.
- `auto_block.min_wazuh_level`: Ngưỡng Wazuh để tự block (mặc định `12`, tương ứng HIGH/CRITICAL).
- `auto_block.auth_failure_min_level`: Ngưỡng riêng cho alert đăng nhập thất bại/brute-force (mặc định `10`); IP nguồn hợp lệ, không nằm trong whitelist và được AI xác minh sẽ được block ngay sau khi phân tích alert. Các nhóm alert khác vẫn dùng `min_wazuh_level`.
- `whitelist`: Danh sách IP hoặc subnet CIDR (ví dụ `192.168.1.0/24`) không bao giờ bị chặn.
- `wazuh.ignore_rules`: Danh sách rule ID cần bỏ qua.
- `wazuh.ignore_groups`: Danh sách nhóm rule cần bỏ qua.
- `logging`: Đường dẫn `detail_log` và `action_log`.
- `nftables`: Cấu hình bảng/chain `nftables`.
- `response_actions.enabled`: Bật/tắt nút xử lý tiến trình/thư mục (mặc định bật, nhưng yêu cầu cấu hình admin bên dưới).
- `response_actions.allowed_directories`: Danh sách thư mục gốc cho phép xóa thư mục con. Mặc định chỉ gồm `/tmp`, `/var/tmp`, `/dev/shm`; không cho xóa chính thư mục gốc.
- `telegram.admin_user_ids`: Danh sách Telegram user ID được phép bấm xác nhận thao tác tiến trình/thư mục. Nếu để trống, bot dùng `chat_id` làm admin khi đó là ID số dương của chat riêng; chat nhóm/channel không tự cấp quyền và cần khai báo user ID cá nhân.

---

## Khởi chạy

```bash
python3 main.py
```

Khi khởi động thành công, hệ thống sẽ:
1. Bắt đầu theo dõi các alert mới ghi vào `alerts.json`.
2. Bật luồng lắng nghe lệnh và nút bấm từ Telegram.
3. Tự block alert đạt ngưỡng tương ứng (`auth_failure_min_level` cho đăng nhập thất bại, `min_wazuh_level` cho alert khác) khi xác minh whitelist thành công, IP mục tiêu hợp lệ và không nằm trong whitelist. Rule được giữ đến khi admin unblock.

Nút block thủ công được gửi nếu alert có IP mục tiêu hợp lệ, Python xác minh whitelist và IP không nằm trong whitelist, trừ khi IP đó đã được auto-block thành công. Vì vậy AI không cần phải đề xuất block thì admin mới có thể bấm block thủ công; nếu không có mục tiêu IP an toàn để block, Telegram chỉ hiện nút theo dõi/bỏ qua.

Để bật thao tác tiến trình/thư mục khi bot chat riêng, không cần nhập lại ID: nếu `telegram.admin_user_ids` để trống, bot tự dùng chat ID số dương làm user ID admin. Nếu bot chạy trong chat nhóm/channel, hãy khai báo Telegram user ID cá nhân vào danh sách này. Khi AI xác định có bằng chứng tiến trình độc hại và alert chứa PID/executable có thể xác minh, thông báo Telegram sẽ có nút hành động. Admin phải bấm nút hành động rồi xác nhận lần hai. Dừng tiến trình chỉ gửi `SIGTERM`; thao tác từ chối nếu PID đã đổi executable hoặc Linux agent không hỗ trợ pidfd. Xóa thư mục chỉ áp dụng cho đường dẫn nằm dưới `response_actions.allowed_directories`, yêu cầu xác nhận lần hai và xóa toàn bộ nội dung trong thư mục đó. Các lệnh chạy dưới quyền SSH user đã cấu hình, không dùng `sudo`; chỉ cấp cho user quyền tối thiểu cần thiết và cài host key vào `known_hosts` để xác thực đúng agent. Mọi kết quả được ghi vào `agent_actions.log`.

---

## Tương tác qua Telegram

Bot chỉ phản hồi đúng `TELEGRAM_CHAT_ID` đã cấu hình:

- **Cảnh báo tự block:** Chỉ xảy ra khi auto-block bật, alert đạt ngưỡng tương ứng, AI đề xuất block và Python xác minh mục tiêu không nằm trong whitelist. Telegram ghi rõ IP/hướng và kết quả; dùng `/unblock-src <ip>`, `/unblock-dst <ip>` hoặc `/unblock <ip>` để gỡ.
- **Block thủ công:** Alert có IP mục tiêu đã xác minh và không nằm trong whitelist sẽ kèm nút block thủ công và bỏ qua, kể cả khi AI không đề xuất block. Alert không có IP hợp lệ/không xác minh được whitelist sẽ không có nút block.
- **Gửi lệnh trực tiếp:**
  - `/help` hoặc `/start`: Xem hướng dẫn nhanh.
  - `/block <ip>`: Kiểm tra IP hợp lệ + whitelist rồi thực thi chặn ngay qua `nftables`.
  - `/block-src <ip>`: Chặn IP nguồn trên các chain đã cấu hình trong `nftables.chains`.
  - `/block-dst <ip>`: Chặn IP đích/C2 trên các chain trong `nftables.destination_chains`.
  - `/unblock <ip>`: Gỡ các rule block do Mini-SOC tạo cho IP đó.
  - `/unblock-src <ip>`: Chỉ gỡ rule block IP nguồn do Mini-SOC tạo.
  - `/unblock-dst <ip>`: Chỉ gỡ rule block IP đích do Mini-SOC tạo.
  - `/detail [ip hoặc alert_id]`: Xem tối đa 3 bản ghi phân tích chi tiết gần nhất từ `agent_detail.log` (bỏ trống tham số để xem 3 bản ghi mới nhất).
- **Nhắn tin tự nhiên:**
  - Ví dụ: *"Kiểm tra giúp tôi IP 1.2.3.4"*, *"Lịch sử alert gần đây thế nào?"*, *"Block giúp tôi IP 1.2.3.4"*.
  - Python sẽ tự trích xuất IP/`alert_id`, thu thập dữ liệu từ log và gửi AI tổng hợp trả lời. Lệnh block thủ công vẫn kiểm tra whitelist trước khi thực thi.

`/unblock` chỉ gỡ rule có dấu nhận diện do Mini-SOC thêm từ phiên bản này trở đi. Các rule block được tạo bởi phiên bản cũ không có dấu nhận diện nên cần gỡ thủ công để tránh xóa nhầm rule firewall khác.
