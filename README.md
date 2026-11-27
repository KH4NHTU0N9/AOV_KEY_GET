# AOV_KEY_GET — KT AOV Ad-Link Get-Key & Anti-Bot Portal

Hệ thống cấp Key miễn phí qua trang vượt link quảng cáo (**Ad-Link / Traffic Monetization**) tích hợp nhiều lớp **chống bot** và đồng bộ trực tiếp sang server cấp phép [AOV_KEY_SYSTEMS](https://github.com/KH4NHTU0N9/AOV_KEY_SYSTEMS).

---

## 1. Kiến trúc & Luồng hoạt động

```
Người dùng mở Web Get-Key (?code=<device_id>)
   │
   ▼
Bước 1: Xác minh Anti-Bot (Cloudflare Turnstile hoặc Math Proof Challenge)
   │  └─ Kiểm tra User-Agent, giới hạn IP (MAX_SESSIONS_PER_IP / MAX_KEYS_PER_IP)
   ▼
Bước 2: Tạo phiên vượt link (POST /api/v1/sessions)
   │  ├─ Sinh claim_token ký HMAC-SHA256 dùng 1 lần (hết hạn 15 phút)
   │  ├─ Gọi API rút gọn link quảng cáo (yeumoney / link4m / layma / traffic1s / custom)
   │  └─ Trả về link rút gọn kèm hộp thoại "Key link -> OPEN LINK"
   ▼
Bước 3: Người dùng vượt quảng cáo trên mạng ad-link → quay về /unlock?token=<claim_token>
   │  ├─ Xác thực chữ ký HMAC-SHA256 & thời hạn token
   │  ├─ Kiểm tra thời gian tối thiểu (MIN_ELAPSED_SECONDS >= 15s) chặn bot bypass nhanh
   │  └─ Đánh dấu claimed_at nguyên tử trong SQLite (chống dùng lại / race condition)
   ▼
Bước 4: Cấp License Key (24 giờ / 1 thiết bị)
   ├─ Nếu nối KEYAUTH_URL + KEYAUTH_ADMIN_TOKEN → gọi POST /api/admin/keys tạo key thật trên AOV_KEY_SYSTEMS
   └─ Hoặc cấp key độc lập (Standalone mode) và hiển thị nút Copy Key
```

---

## 2. Tính năng chống bot & bảo mật

* **Chữ ký HMAC-SHA256 trên `claim_token`**: Mọi sửa đổi hoặc tự chế `token` trên URL `/unlock?token=...` đều bị từ chối (`403 Forbidden`).
* **Cloudflare Turnstile + Fallback Challenge**: Hỗ trợ bật Cloudflare Turnstile (`TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY`), đồng thời có sẵn Challenge ký HMAC khi chạy thử cục bộ.
* **Kiểm tra thời gian vượt tối thiểu (`MIN_ELAPSED_SECONDS`)**: Ghi nhận thời điểm tạo phiên `created_at`; nếu quay về `/unlock` nhanh hơn ngưỡng tối thiểu (ví dụ bot tự curl thẳng callback), hệ thống chặn cấp key (`429`).
* **Chống phát trùng / Race condition (`mark_claimed_atomic`)**: Sử dụng câu lệnh SQLite `UPDATE ... WHERE claimed_at IS NULL` bảo đảm mỗi phiên vượt link chỉ cấp đúng 1 key duy nhất.
* **Rate Limiting theo IP**: Giới hạn số phiên (`MAX_SESSIONS_PER_IP`) và số key miễn phí nhận được (`MAX_KEYS_PER_IP`) trong mỗi cửa sổ `RATE_WINDOW_SECONDS`.

---

## 3. Các nhà cung cấp Ad-Link hỗ trợ (`shorteners.py`)

| `AD_PROVIDER` | Dịch vụ | Cấu hình |
| :--- | :--- | :--- |
| `demo` | Chế độ test cục bộ | Không cần API token (trả thẳng `/unlock?token=...`) |
| `yeumoney` | YeuMoney | Đặt `AD_API_TOKEN` lấy từ trang quản trị YeuMoney |
| `link4m` | Link4m | Đặt `AD_API_TOKEN` |
| `layma` | LayMa | Đặt `AD_API_TOKEN` (`tokenConnect`) |
| `traffic1s` | Traffic1s | Đặt `AD_API_TOKEN` |
| `custom` | Tự cấu hình | Đặt `AD_CUSTOM_API_TEMPLATE=https://domain/api?key={api}&url={url}` |

---

## 4. Cài đặt & Chạy thử

### Chạy trực tiếp bằng Python

```bash
cp .env.example .env
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements.txt

uvicorn app:app --app-dir backend --host 0.0.0.0 --port 8010
```

* Trang Get-Key: `http://127.0.0.1:8010/` (hoặc `http://127.0.0.1:8010/get-key/?code=test123`)
* Trang Admin: `http://127.0.0.1:8010/admin` (token in ra trong log lúc khởi động hoặc lưu ở `backend/data/.admin_token`)

### Kết nối tự động sang `AOV_KEY_SYSTEMS`

Trong file `.env`, khai báo địa chỉ server `AOV_KEY_SYSTEMS` và Admin Token tương ứng:

```env
KEYAUTH_URL=http://127.0.0.1:8000
KEYAUTH_ADMIN_TOKEN=<ADMIN_TOKEN_CUA_KEY_AUTH_SYSTEM>
FREE_KEY_DURATION_HOURS=24
FREE_KEY_PREFIX=KTAOVFREE
```

Mỗi khi người dùng vượt link thành công, `AOV_KEY_GET` sẽ gọi sang `AOV_KEY_SYSTEMS` để tạo key thật (ký Ed25519 hợp lệ cho cả app iOS & Android APK `KT AOV`).

### Chạy bằng Docker

```bash
cp .env.example .env
docker compose up -d --build
```

---

## 5. Kiểm thử tự động

```bash
backend/.venv/bin/pytest -v
```
