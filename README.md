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

## 4. Cách dùng chi tiết

### A. Chạy thử ngay trên máy (chế độ `demo`)

```bash
cd aov-key-get
cp .env.example .env
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements.txt

uvicorn app:app --app-dir backend --host 0.0.0.0 --port 8010
```

1. Mở trình duyệt vào `http://127.0.0.1:8010/get-key/?code=test123`.
2. Giải câu hỏi chống bot rồi bấm **GET KEY**.
3. Trong hộp thoại **Key link**, bấm **OPEN LINK**.
4. Chờ `3` giây (`DEMO_MIN_WAIT_SECONDS`), trang `/unlock` tự cấp key dạng `KTAOVFREE-XXXX-XXXX-XXXX` và hiện nút **Copy Key**.

> Hệ thống tự đọc file `.env` ở thư mục gốc khi khởi động (`uvicorn` hoặc Docker).

---

### B. Cấu hình chạy thật (kiếm tiền vượt link + cấp key dùng cho iOS / Android)

Mở file `.env` và điền các mục sau:

1. **Đưa web ra Internet (`PUBLIC_BASE_URL`):**
   * Chạy qua domain VPS hoặc Cloudflare Tunnel (`cloudflared tunnel --url http://127.0.0.1:8010`), rồi gán địa chỉ HTTPS vào:
     ```env
     PUBLIC_BASE_URL=https://getkey.yourdomain.com
     ```
2. **Gắn API nhà mạng vượt link (`AD_PROVIDER`, `AD_API_TOKEN`):**
   * Đăng nhập trang YeuMoney / Link4m / LayMa / Traffic1s → lấy API Token → điền vào `.env`:
     ```env
     AD_PROVIDER=yeumoney
     AD_API_TOKEN=TOKEN_CUA_BAN
     MIN_ELAPSED_SECONDS=15
     ```
3. **Bật Cloudflare Turnstile (chống bot thật):**
   * Tạo widget tại Cloudflare Dashboard → Turnstile, thêm domain của bạn rồi điền:
     ```env
     TURNSTILE_SITE_KEY=0x4AAAAAAA...
     TURNSTILE_SECRET_KEY=0x4AAAAAAA...
     ```
   * *(Nếu để trống 2 dòng này, web tự dùng Challenge toán học ký HMAC.)*
4. **Nối tự động sang `AOV_KEY_SYSTEMS` để cấp key thật cho App:**
   * Bật server [AOV_KEY_SYSTEMS](https://github.com/KH4NHTU0N9/AOV_KEY_SYSTEMS) (mặc định port `8000`), lấy Admin Token của server đó (`backend/data/.admin_token` bên `AOV_KEY_SYSTEMS`) và điền vào `.env` của `AOV_KEY_GET`:
     ```env
     KEYAUTH_URL=http://127.0.0.1:8000
     KEYAUTH_ADMIN_TOKEN=<ADMIN_TOKEN_CUA_AOV_KEY_SYSTEMS>
     FREE_KEY_DURATION_HOURS=24
     FREE_KEY_PREFIX=KTAOVFREE
     ```
   * Khi người dùng vượt link xong, `AOV_KEY_GET` tự gọi `POST /api/admin/keys` tạo key thật hạn `24h / 1 thiết bị` có chữ ký Ed25519 hợp lệ cho cả app iOS (`.ipa`) và Android (`.apk`).

---

### C. Cách người chơi lấy Key & nhập vào App KT AOV

1. Mở trình duyệt vào link Get-Key của bạn (ví dụ `https://getkey.yourdomain.com/get-key/?code=<mã_máy>` hoặc vào thẳng `/`).
2. Nhập mã bất kỳ nếu ô `Code` trống → tick xác minh **Cloudflare Turnstile** → bấm **GET KEY**.
3. Bấm **OPEN LINK** để qua trang vượt link quảng cáo (YeuMoney / Link4m / ...).
4. Hoàn tất bước trên trang quảng cáo, trình duyệt tự chuyển về trang `/unlock?token=...` và hiển thị Key miễn phí (`24h / 1 thiết bị`).
5. Bấm **Copy Key** → mở game **KT AOV** (iOS/Android) → dán key vào ô đăng nhập rồi bấm **Login** (hoặc nút **Dán** trong hộp thoại login).

---

### D. Trang Admin theo dõi & kiểm soát

1. Lấy Admin Token của `AOV_KEY_GET` trong log lúc server khởi động hoặc đọc file `backend/data/.admin_token`.
2. Mở `http://127.0.0.1:8010/admin` (hoặc `https://getkey.yourdomain.com/admin`), dán Admin Token rồi bấm **Đăng nhập**.
3. Tại đây xem được: tổng số phiên vượt link, số key đã phát, nhật ký IP/lý do bị chặn bot (`too_fast`, `turnstile_failed`, `invalid_hmac_token`, `ip_key_quota_reached`).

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
