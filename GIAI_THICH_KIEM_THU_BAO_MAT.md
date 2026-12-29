# GIẢI THÍCH CHI TIẾT PHẦN KIỂM THỬ BẢO MẬT — ỨNG DỤNG BODIFY

Tài liệu này giải thích chi tiết **cách tổ chức, cơ chế hoạt động bên dưới, ý nghĩa của từng ca kiểm thử (35/35 ca)** và **cách tự chạy kiểm thử bảo mật** trên cả hai phân hệ Backend (`BodifyBackend`) và Mobile (`BodifyUI`), kèm phần giải đáp các câu hỏi thường gặp khi trình bày/vấn đáp.

---

## 1. Tổng quan kiến trúc kiểm thử bảo mật

Bộ kiểm thử bảo mật của Bodify được chia thành **2 tầng độc lập**, bám sát 2 bộ chuẩn quốc tế là **OWASP API Security Top 10:2023** (phía máy chủ) và **OWASP MASVS v2.1** (phía thiết bị di động):

| Phân hệ | Thư mục chứa test | Công cụ chạy | Số file | Số ca test | Kiểu kiểm thử |
| --- | --- | --- | :-: | :-: | --- |
| **Backend** | `BodifyBackend/tests/security/` | `pytest` + FastAPI `TestClient` | 4 | **23** | Integration Test (chạy DB & Auth thật) |
| **Mobile** | `BodifyUI/test/security/` | `flutter test` (`flutter_test`) | 3 | **12** | Unit Test + Widget Test + Static Check |
| **Tổng cộng** | | | **7** | **35** | Bao phủ cả **ca hợp lệ** lẫn **ca vi phạm** |

### Cấu trúc thư mục liên quan

```text
bodify/
├── BAO_CAO_KIEM_THU_BAO_MAT.md                     # Báo cáo kết quả tổng hợp & bảng đối chiếu
├── GIAI_THICH_KIEM_THU_BAO_MAT.md                  # Tài liệu giải thích chi tiết (file này)
├── BodifyBackend/
│   ├── pytest.ini                                  # Cấu hình pytest (testpaths = tests)
│   └── tests/
│       ├── conftest.py                             # Fixture dùng chung (client, clean_slate, owner, stranger...)
│       └── security/
│           ├── test_auth_jwt_session.py            # 9 ca: Xác thực, JWT, thu hồi phiên, OAuth
│           ├── test_authorization_idor_rbac.py     # 5 ca: IDOR, Mass Assignment, Admin MFA, RBAC, RLS
│           ├── test_pii_masking_db.py              # 2 ca: Che giấu PII & fail-closed PostgreSQL Role
│           └── test_upload_storage_cors_ai.py      # 7 ca: Upload ảnh, EXIF/GPS, Storage, CORS, AI
└── BodifyUI/
    └── test/
        └── security/
            ├── token_storage_security_test.dart    # 3 ca: Lưu trữ & migrate JWT trong KeyStore/Keychain
            ├── biometric_lock_security_test.dart   # 4 ca: Khóa sinh trắc học, timeout 5p, chống lùi giờ
            └── mobile_config_security_test.dart    # 5 ca: HTTPS, Network Security, Quyền, Obfuscation, Secrets
```

---

## 2. Cơ chế hoạt động bên dưới (Under the Hood)

### 2.1. Phía Backend — Vì sao chạy Integration Test thật thay vì Mock DB?

Trong `BodifyBackend/tests/conftest.py`, toàn bộ bộ test Backend **không mock PostgreSQL và không mock Supabase Auth (GoTrue)**. Thay vào đó, FastAPI `TestClient(app)` gọi thẳng vào các router thật và kết nối vào **Supabase Local** đang chạy trên Docker (PostgreSQL cổng `54322`, GoTrue Auth cổng `54321`).

Lý do:
- Quyền sở hữu (chống IDOR) nằm ở câu lệnh `WHERE user_id = ...` trong SQL.
- Thu hồi phiên tức thì phụ thuộc vào bảng `auth.sessions` và cột `auth.users.banned_until` của GoTrue.
- Che giấu PII ở tầng DB phụ thuộc vào **PostgreSQL Role `bodify_pii_masked`** và view `masked.accounts`.
- Bảo vệ bảng phân quyền phụ thuộc vào cờ **Row Level Security (`relrowsecurity`)** của PostgreSQL.
- Nếu mock DB thì chỉ đang kiểm thử... bản mock, không chứng minh được DB thật có chặn tấn công hay không.

#### Cách quản lý dữ liệu sạch trong `conftest.py`
Vì tạo tài khoản và bản ghi thật trong DB, `conftest.py` định nghĩa các fixture sau để tránh làm bẩn dữ liệu demo/sản xuất:
- **`TEST_EMAIL_PREFIX = "pytest-"`**: Mọi tài khoản do pytest sinh ra đều có email dạng `pytest-<random>@example.com`.
- **`clean_slate` (`scope="session", autouse=True`)**: Tự động chạy `_purge_test_accounts()` **trước khi bắt đầu** (dọn tàn dư nếu lần chạy trước bị ngắt ngang) và **sau khi kết thúc** toàn bộ phiên test. Hàm này xóa tường minh dữ liệu ở các bảng `meals`, `nutrition_targets`, `workout_sessions`, `workout_plans`, `body_metrics`, `schedules`, `user_profiles` và cuối cùng là `auth.users`.
- **`client` (`scope="session"`)**: Khởi tạo FastAPI `TestClient(app)` dùng chung cho cả phiên.
- **`account` / `credentials`**: Factory tạo nhanh tài khoản mới qua `POST /api/v1/auth/register` và trả về header `{"Authorization": "Bearer <token>"}` (riêng `credentials` trả thêm `email` và `password` để test đổi mật khẩu/email hoặc nâng quyền admin).
- **`owner` và `stranger`**: Hai người dùng bình thường độc lập, chuyên dùng để kiểm thử cô lập dữ liệu (IDOR).
- **`plan_with_day`**: Tạo sẵn một giáo án tập luyện có 1 ngày tập và 3 hiệp (sets) thuộc về `owner` thông qua chính API thật.
- **Các fixture admin** (nhập từ `test_admin_mfa.py` và `test_admin_roles.py`): `_make_admin`, `_totp` (tính mã OTP 6 số theo thuật toán RFC 6238), `make_role`, `make_staff`, `superadmin`.

### 2.2. Phía Mobile — Unit Test, Widget Test & Kiểm tra tĩnh

Bộ test trong `BodifyUI/test/security/` chạy hoàn toàn bằng `flutter test` trên máy phát triển mà không cần bật Backend hay Android Emulator:
- **Mock bộ nhớ thiết bị**: Dùng `FlutterSecureStorage.setMockInitialValues(...)` và `SharedPreferences.setMockInitialValues(...)` để giả lập trạng thái bộ nhớ trước và sau mỗi thao tác lưu/migrate/xóa token.
- **Mock sinh trắc học & đồng hồ**: Tạo lớp `_MockLocalAuth` (kế thừa `Fake implements LocalAuthentication`) để ép trả về lỗi `biometricLockout`, `userCanceled` hoặc thành công; đồng thời truyền hàm `now: () => clock` vào `BiometricService` để tua nhanh thời gian (`+4p59s`, `+5p00s`) hoặc **tua lùi thời gian (`-10p`)** mà không phải chờ thật 5 phút.
- **Widget Test (`testWidgets`)**: Render thật widget `BiometricLockGate` bọc quanh một màn hình nhạy cảm để kiểm tra lớp phủ khóa, `ExcludeSemantics`, `ExcludeFocus` và chặn nút Back trên `SystemChannels.platform`.
- **Static Config Test**: Đọc trực tiếp file cấu hình Android (`network_security_config.xml`, `AndroidManifest.xml`, `build.gradle`, `scripts/build-release.ps1`) và quét regex toàn bộ file `.dart` trong `lib/` để ngăn rò rỉ khóa bí mật.

---

## 3. Giải thích chi tiết 23 ca kiểm thử Backend

### 3.1. File 1: `test_auth_jwt_session.py` — Xác thực, JWT & Quản lý phiên (9 ca)

File này kiểm tra nhóm lỗ hổng **OWASP API2: Broken Authentication** và **RFC 7519 (JWT)**.

1. **`test_valid_register_login_and_refresh_flow_succeeds` (`SEC-BE-01` — Hợp lệ)**
   - **Mục đích:** Đảm bảo luồng xác thực bình thường không bị ảnh hưởng bởi các lớp bảo vệ.
   - **Kịch bản:** Đăng ký tài khoản mới → gọi `GET /auth/me` (`200`, `role == "user"`) → gọi `POST /auth/login` lấy cặp `access_token`/`refresh_token` → gọi `POST /auth/refresh` lấy `access_token` mới → dùng token mới gọi lại `/auth/me` (`200`).
   - **Đối chiếu DB:** Query thẳng `auth.users JOIN public.user_profiles` xác nhận đúng email và `role = 'user'`.

2. **`test_missing_or_malformed_bearer_token_returns_401` (`SEC-BE-02` — Vi phạm)**
   - **Mục đích:** Đảm bảo mọi route yêu cầu đăng nhập đều từ chối khi header xác thực không hợp lệ.
   - **Kịch bản:** Gửi 5 biến thể vào `GET /auth/me`: không có header, `Authorization: ""`, `Basic dXNlcjpwYXNz`, `Bearer not-a-jwt`, `Bearer a.b.c`. Tất cả phải trả `401`.

3. **`test_jwt_alg_none_and_hs256_forged_tokens_are_rejected` (`SEC-BE-03` — Vi phạm)**
   - **Mục đích:** Chặn tấn công **JWT Algorithm Confusion** (giả mạo chữ ký).
   - **Kịch bản:**
     - Tự mã hóa base64url một JWT có header `{"alg": "none", "typ": "JWT"}` không có chữ ký.
     - Tự ký một JWT bằng thuật toán đối xứng `HS256` với secret giả.
     - Gửi cả 2 lên `/auth/me` → server ghim cứng xác minh bất đối xứng (`ES256`/`RS256`) qua JWKS nên cả 2 đều bị từ chối `401`.

4. **`test_logout_revokes_jwt_immediately` (`SEC-BE-04` — Hợp lệ & Vi phạm)**
   - **Mục đích:** Khắc phục nhược điểm cố hữu của JWT stateless (vẫn còn hiệu lực đến khi hết hạn dù đã đăng xuất).
   - **Kịch bản:** Gọi `/auth/me` (`200`) → gọi `POST /auth/logout` (`204`) → dùng lại chính JWT đó gọi `/auth/me` → phải trả `401` ngay lập tức do phiên đã bị thu hồi trong `auth.sessions`.

5. **`test_banned_user_is_refused_immediately_with_valid_jwt` (`SEC-BE-05` — Vi phạm)**
   - **Mục đích:** Khi quản trị viên khóa tài khoản, kẻ tấn công đang cầm JWT còn hạn phải bị đá văng ngay.
   - **Kịch bản:** Cập nhật `auth.users.banned_until = now + 7 ngày` trực tiếp trong DB → gọi lại `/auth/me` bằng JWT vừa dùng thành công trước đó → trả `401` ngay ở request đầu tiên.

6. **`test_forgot_password_does_not_leak_account_existence` (`SEC-BE-06` — Vi phạm)**
   - **Mục đích:** Chống **Account Enumeration** (kẻ tấn công thử hàng loạt email để biết ai đã đăng ký Bodify).
   - **Kịch bản:** Gọi `POST /auth/forgot-password` cho 1 email đã đăng ký và 1 email ngẫu nhiên không tồn tại → cả 2 đều phải trả `202 Accepted` với nội dung JSON **giống hệt nhau**.

7. **`test_change_password_requires_reauthentication_and_revokes_session` (`SEC-BE-07` — Hợp lệ & Vi phạm)**
   - **Mục đích:** Ngăn kẻ chiếm quyền thiết bị tạm thời đổi mật khẩu cướp tài khoản, và đảm bảo mọi phiên cũ bị vô hiệu sau khi đổi.
   - **Kịch bản:** Gọi `PUT /auth/password` với mật khẩu cũ sai (`401`) → gọi lại với mật khẩu cũ đúng (`204`) → JWT cũ gọi `/auth/me` bị `401` → đăng nhập bằng mật khẩu cũ thất bại (`401`), đăng nhập bằng mật khẩu mới thành công (`200`).

8. **`test_change_email_requires_reauthentication` (`SEC-BE-08` — Vi phạm)**
   - **Mục đích:** Tương tự đổi mật khẩu, đổi email bắt buộc nhập đúng mật khẩu hiện tại.
   - **Kịch bản:** Gọi `PUT /auth/email` kèm mật khẩu sai → bị chặn `401`.

9. **`test_oauth_endpoints_reject_invalid_tokens_and_unknown_providers` (`SEC-BE-09` — Vi phạm)**
   - **Mục đích:** Bảo vệ điểm cuối đăng nhập mạng xã hội.
   - **Kịch bản:** Gọi `/auth/oauth/unknown-provider/url` trả `404`; gọi `/auth/oauth/complete` khi thiếu token hoặc token giả đều trả `401`.

---

### 3.2. File 2: `test_authorization_idor_rbac.py` — Phân quyền, IDOR, Admin MFA & RLS (5 ca)

File này kiểm tra **OWASP API1 (BOLA/IDOR)**, **API3 (Mass Assignment)**, **API5 (BFLA/RBAC)** và **RFC 6238 (TOTP MFA)**.

1. **`test_idor_owner_allowed_and_stranger_denied_with_db_integrity` (`SEC-BE-10` — Hợp lệ & Vi phạm)**
   - **Mục đích:** Chứng minh người dùng A tuyệt đối không thể đọc/sửa/xóa dữ liệu cá nhân của người dùng B dù đoán được ID.
   - **Kịch bản:**
     - `owner` xem và đổi tên giáo án thành `"Owner Updated Plan"` → `200`.
     - `stranger` thử `GET`/`PUT`/`DELETE` giáo án, `DELETE` ngày tập, `DELETE` chỉ số cơ thể (`body_metrics`), `PUT`/`DELETE` bữa ăn (`meals`) và `POST` phân tích ảnh bữa ăn của `owner` → **tất cả đều trả `404`** (trả `404` thay vì `403` để không tiết lộ ID đó có tồn tại hay không).
     - Truy vấn trực tiếp PostgreSQL kiểm tra `workout_plans.name`, `body_metrics`, `meals.name` vẫn còn nguyên.
     - Cuối cùng `owner` tự xóa dữ liệu của mình → `204`.

2. **`test_mass_assignment_user_cannot_escalate_role_via_profile_update` (`SEC-BE-11` — Vi phạm)**
   - **Mục đích:** Chống leo thang đặc quyền qua **Mass Assignment**.
   - **Kịch bản:** User thường gửi `{"name": "Regular User", "role": "superadmin"}` lên `PUT /api/v1/profile`. Schema Pydantic `ProfileUpdate` loại bỏ trường `role`; kiểm tra lại cả `/auth/me` lẫn `SELECT role FROM user_profiles` trong DB đều vẫn là `'user'`.

3. **`test_admin_mfa_aal2_enforced_and_qr_is_safe_data_uri` (`SEC-BE-12` — Hợp lệ & Vi phạm)**
   - **Mục đích:** Đảm bảo khu vực quản trị bắt buộc xác thực 2 lớp (MFA TOTP, đạt mức `aal2`).
   - **Kịch bản 5 bước:**
     1. User thường gọi `/admin/analytics/overview` và `/admin/mfa/status` → `403`.
     2. Nâng tài khoản thành `superadmin` nhưng chưa cài MFA → gọi admin route bị chặn `403` với mã lỗi `mfa_enroll_required`.
     3. Gọi `POST /admin/mfa/enroll` (`201`) → xác nhận ảnh QR trả về dạng `data:image/svg+xml;base64,...` (tránh nhúng raw inline SVG dễ gây XSS).
     4. Tự sinh mã TOTP 6 số từ `secret`, gọi `POST /admin/mfa/verify` lấy token `aal2` → gọi `/admin/analytics/overview` thành công (`200`).
     5. Đăng nhập mới bằng mật khẩu (chỉ đạt `aal1`) → không thể vào `/admin/*`, không thể enroll thêm factor thứ 2, và không thể xóa factor hiện tại (tất cả đều trả `403 mfa_verify_required`).

4. **`test_granular_rbac_and_superadmin_only_role_management` (`SEC-BE-13` — Hợp lệ & Vi phạm)**
   - **Mục đích:** Kiểm tra nguyên tắc đặc quyền tối thiểu (Least Privilege) giữa các nhân viên quản trị.
   - **Kịch bản:** Tạo một vai trò chỉ có duy nhất quyền `foods.view` và gán cho `food_staff`.
     - Gọi `GET /admin/foods` → `200`.
     - Gọi `/admin/users`, `/admin/analytics/overview`, `/admin/exercises` → `403 permission_denied`.
     - Thử gọi `POST /admin/roles` tạo vai trò mới có quyền `users.ban` → `403 superadmin_required`.

5. **`test_rls_enabled_on_admin_rbac_tables` (`SEC-BE-14` — Hợp lệ)**
   - **Mục đích:** Ngăn người dùng dùng anon/authenticated key của Supabase gọi thẳng PostgREST đọc trộm bảng phân quyền.
   - **Kịch bản:** Truy vấn `pg_class` kết hợp `pg_namespace` kiểm tra cả 4 bảng `permissions`, `admin_roles`, `admin_role_permissions`, `user_admin_roles` đều có `relrowsecurity = True`.

---

### 3.3. File 3: `test_pii_masking_db.py` — Che giấu PII ở tầng Database (2 ca)

File này kiểm tra **OWASP API3 (Broken Object Property Level Authorization)** và phòng thủ theo chiều sâu ở tầng PostgreSQL.

1. **`test_pii_is_masked_for_regular_admin_and_visible_for_superadmin` (`SEC-BE-15` — Hợp lệ & Vi phạm)**
   - **Mục đích:** Ngay cả nhân viên admin có đủ 13 quyền nghiệp vụ cũng không được phép xem dữ liệu cá nhân thô (PII) của người dùng; chỉ `superadmin` mới được xem.
   - **Kịch bản:**
     - Tạo user có tên `"Trần Bảo Mật"`, ngày sinh `"1998-08-20"`.
     - `staff` (admin thường có đủ 13 quyền) gọi `GET /admin/users/{uid}` → nhận được email đã che `xx***@domain`, tên `"Trần B***"`, `date_of_birth: None`, `birth_year: 1998`, `avatar_url: None`, `pii_masked: True`.
     - `staff` thử tấn công suy diễn (oracle search) bằng cách tìm kiếm chuỗi con nằm trong phần email bị che → không trả về user đó.
     - `superadmin` gọi cùng API → thấy đủ email thật, tên thật, ngày sinh thật và `pii_masked: False`.

2. **`test_postgres_role_bodify_pii_masked_denies_raw_pii_tables` (`SEC-BE-16` — Vi phạm)**
   - **Mục đích:** Chứng minh cơ chế che PII không chỉ là "che bằng code Python" (dễ bị sót khi dev viết thêm endpoint mới) mà được **ép buộc ở tầng PostgreSQL (fail-closed)**.
   - **Kịch bản:** Trong 1 transaction, gọi `mask_personal_data(db)` (chạy `SET LOCAL ROLE bodify_pii_masked`), sau đó thử thực thi 4 câu SQL trực tiếp:
     - `SELECT email FROM auth.users LIMIT 1`
     - `SELECT name, date_of_birth FROM public.user_profiles LIMIT 1`
     - `SELECT content FROM public.chat_messages LIMIT 1`
     - `UPDATE public.user_profiles SET role = 'superadmin' WHERE false`
     - Cả 4 câu đều bị PostgreSQL từ chối bằng `ProgrammingError` (`permission denied`) và rollback qua savepoint an toàn.

---

### 3.4. File 4: `test_upload_storage_cors_ai.py` — Upload ảnh, EXIF/GPS, Storage, CORS & AI (7 ca)

File này kiểm tra **OWASP API4 (Unrestricted Resource Consumption)** và **API8 (Security Misconfiguration)**.

1. **`test_valid_jpeg_and_rgba_png_pass_decode_and_flatten` (`SEC-BE-17` — Hợp lệ)**
   - Đưa ảnh PNG có kênh trong suốt (`RGBA` 32x32) vào `decode_upload()` → được chấp nhận và chuyển thành `RGB` 32x32 sạch.

2. **`test_image_upload_rejects_empty_non_image_unsupported_and_oversized` (`SEC-BE-18` — Vi phạm)**
   - Kiểm tra `decode_upload()` ném lỗi `InvalidImage` cho cả 4 đầu vào độc hại/quá khổ:
     1. File rỗng (`b""`).
     2. File giả mạo chứa XSS (`b"<script>alert('xss')</script>"`).
     3. Định dạng không nằm trong danh sách cho phép (`BMP`).
     4. Dung lượng vượt ngưỡng `MAX_UPLOAD_BYTES` (`> 8 MB`, chống DoS RAM/băng thông).

3. **`test_image_upload_strips_exif_and_gps_metadata` (`SEC-BE-19` — Vi phạm)**
   - Tạo ảnh JPEG hợp lệ có nhúng thẻ EXIF chứa tên máy `"SecretPhone"` và tọa độ `"Home GPS 21.0285, 105.8542"`.
   - Sau khi qua `decode_upload()` và xuất WebP, mở lại kiểm tra `len(getexif()) == 0` và luồng byte không còn chứa chuỗi `SecretPhone` hay `21.0285` (bảo vệ quyền riêng tư vị trí nhà riêng của người dùng).

4. **`test_profile_avatar_endpoint_rejects_spoofed_content_type` (`SEC-BE-20` — Vi phạm)**
   - Gửi file tên `avatar.jpg` có header `Content-Type: image/jpeg` nhưng ruột là `<script>alert(1)</script>` lên `POST /api/v1/profile/avatar` → server kiểm tra nội dung thực tế (magic bytes / Pillow decode) nên trả `422 Unprocessable Content`.

5. **`test_storage_write_client_isolated_when_write_keys_unset` (`SEC-BE-21` — Vi phạm)**
   - Dùng `monkeypatch` xóa trống `STORAGE_WRITE_*` → gọi `storage._write_client()` phải ném `StorageWriteUnavailable`, chứng minh hệ thống tách biệt khóa đọc catalog và khóa ghi ảnh người dùng, không tự fallback sang khóa khác.

6. **`test_cors_allows_configured_origin_and_blocks_untrusted_origin` (`SEC-BE-22` — Hợp lệ & Vi phạm)**
   - Gửi preflight `OPTIONS /api/v1/health` từ origin quản trị hợp lệ (ví dụ `http://localhost:5173`) → có `Access-Control-Allow-Origin` khớp và **không** bật `Access-Control-Allow-Credentials`.
   - Gửi từ origin lạ `https://evil-attacker.example` → không trả `Access-Control-Allow-Origin`.

7. **`test_ai_coach_and_meal_photo_require_authentication_and_have_daily_limit` (`SEC-BE-23` — Hợp lệ & Vi phạm)**
   - Kiểm tra cấu hình `food_photo_daily_limit > 0` (chống spam đốt chi phí Gemini API).
   - Người dùng đã đăng nhập gọi `GET /ai-coach/sessions` trả `200 []`; người gọi ẩn danh gọi `/ai-coach/sessions` hoặc `/meals/1/photo-analysis` bị chặn `401`.

---

## 4. Giải thích chi tiết 12 ca kiểm thử Mobile

### 4.1. File 5: `token_storage_security_test.dart` — Lưu trữ Token mã hóa (3 ca)

Kiểm tra **OWASP MASVS-STORAGE-1 & MASVS-STORAGE-2**: không lưu JWT bản rõ trong `SharedPreferences` (file XML dễ bị đọc trên máy root hoặc qua backup).

1. **`migrates legacy plaintext tokens out of SharedPreferences into secure storage` (`SEC-MB-01`)**
   - Giả lập người dùng nâng cấp từ phiên bản cũ vẫn còn `bodify.access_token` và `bodify.refresh_token` trong `SharedPreferences`.
   - Khi gọi `readAccessToken()`, `TokenStorage` tự động chuyển **cả hai** token sang `FlutterSecureStorage` (Android KeyStore / iOS Keychain) và xóa sạch bản rõ trong `SharedPreferences`.

2. **`save stores tokens only in FlutterSecureStorage, never in SharedPreferences` (`SEC-MB-02`)**
   - Gọi `TokenStorage.save(...)` → kiểm tra `SharedPreferences` hoàn toàn `null`, chỉ `FlutterSecureStorage` lưu token.

3. **`clear removes tokens from both secure storage and legacy SharedPreferences` (`SEC-MB-03`)**
   - Giả lập cả hai kho đều đang có token → gọi `TokenStorage.clear()` khi đăng xuất → xác nhận cả hai kho đều về `null`.

---

### 4.2. File 6: `biometric_lock_security_test.dart` — Khóa sinh trắc học (4 ca)

Kiểm tra **OWASP MASVS-AUTH-2 & MASVS-PLATFORM**: bảo vệ dữ liệu sức khỏe/tập luyện ngay trên thiết bị khi máy bị người khác cầm.

1. **`starts locked when biometric lock is enabled and stays locked on failed scan` (`SEC-MB-04`)**
   - Khởi tạo `BiometricService` khi cờ `bodify.biometric_enabled = true` → trạng thái ban đầu phải là `locked == true`.
   - Giả lập lỗi `biometricLockout` → trả `BiometricResult.lockedOut` và giữ nguyên `locked == true`.
   - Quét thành công → mới chuyển `locked == false`.

2. **`relocks automatically after 5 minutes away AND when system clock is rolled back` (`SEC-MB-05`)**
   - Đưa app xuống nền (`paused` → `resumed`) sau **4 phút 59 giây** → vẫn mở (`locked == false`).
   - Đưa app xuống nền đủ **5 phút 00 giây** (`BiometricService.relockAfter`) → tự động khóa (`locked == true`).
   - Mở khóa lại rồi giả lập người dùng **chỉnh lùi đồng hồ hệ thống `-10 phút`** để gian lận bộ đếm thời gian → phát hiện khoảng thời gian âm nên **khóa ngay lập tức** (`locked == true`).

3. **`enabling and disabling biometric lock both require authentication` (`SEC-MB-06`)**
   - Thử bật khóa rồi nhấn Hủy (`userCanceled`) → trạng thái vẫn là tắt.
   - Sau khi bật thành công, thử tắt khóa rồi nhấn Hủy → trạng thái vẫn giữ nguyên là bật (ngăn người cầm điện thoại đang mở màn hình tự ý tắt khóa).

4. **`BiometricLockGate covers child and blocks semantics & focus while locked` (`SEC-MB-07`)**
   - Render widget `BiometricLockGate` bọc quanh màn hình giả `"Sensitive Workout Screen"`.
   - Kiểm tra màn hình khóa `BiometricLockView` đang phủ lên trên.
   - Kiểm tra cả `ExcludeSemantics.excluding == true` (chặn trình đọc màn hình / Accessibility Service đọc trộm dữ liệu bên dưới) và `ExcludeFocus.excluding == true` (chặn điều hướng bàn phím/Tab vào màn hình ẩn).
   - Giả lập bấm nút Back (`didPopRoute()`) → trả `true` và phát lệnh `SystemNavigator.pop` (thoát app thay vì pop mất màn hình khóa).

---

### 4.3. File 7: `mobile_config_security_test.dart` — Cấu hình tĩnh & Làm cứng Android (5 ca)

Kiểm tra **OWASP MASVS-NETWORK-1, MASVS-PLATFORM-1, MASVS-RESILIENCE & MASVS-STORAGE**.

1. **`ApiConfig defaults to HTTPS production endpoint` (`SEC-MB-08`)**
   - Đảm bảo `ApiConfig.baseUrl` mặc định bắt đầu bằng `https://`, không gửi dữ liệu qua HTTP không mã hóa ở môi trường thật.

2. **`network_security_config.xml allows cleartext HTTP only for local dev hosts` (`SEC-MB-09`)**
   - Đọc `android/app/src/main/res/xml/network_security_config.xml`, đảm bảo không bật `<base-config cleartextTrafficPermitted="true">` toàn cục, và danh sách domain cho phép HTTP chỉ đúng 3 host phát triển nội bộ: `{'10.0.2.2', '127.0.0.1', 'localhost'}`.

3. **`AndroidManifest enforces networkSecurityConfig, biometric and read-only health permissions` (`SEC-MB-10`)**
   - Kiểm tra `AndroidManifest.xml` có gắn `android:networkSecurityConfig="@xml/network_security_config"`, khai báo `USE_BIOMETRIC`, có quyền đọc Health Connect (`READ_STEPS`) nhưng **không xin bất kỳ quyền `WRITE_*` nào** (nguyên tắc quyền tối thiểu), và `camera` đặt `required="false"`.

4. **`Release build enables R8 minification, resource shrinking and Dart obfuscation` (`SEC-MB-11`)**
   - Kiểm tra `android/app/build.gradle` có `minifyEnabled = true`, `shrinkResources = true` (làm rối & thu gọn mã Java/Kotlin bằng R8) và `scripts/build-release.ps1` có cờ `--obfuscate` và `--split-debug-info=` (làm rối mã Dart chống dịch ngược).

5. **`No server secrets (Gemini, Supabase service_role, R2 keys) are hardcoded in lib/` (`SEC-MB-12`)**
   - Quét đệ quy toàn bộ file `.dart` trong `BodifyUI/lib/` bằng 5 biểu thức chính quy để đảm bảo không có khóa bí mật phía server nào (`GEMINI_API_KEY`, `AIzaSy...`, `sb_secret_...`, `SUPABASE_SECRET_KEY`, `STORAGE_SECRET_KEY`) bị nhúng cứng vào APK.

---

## 5. Hướng dẫn chạy kiểm thử từng bước (Windows PowerShell)

### 5.1. Chạy kiểm thử bảo mật Backend

**Bước 1 — Đảm bảo Docker Desktop và Supabase Local đang chạy:**
```powershell
cd D:\HocBai\Nam5_Ki1\anToanBaoMatDiDong\bodify\BodifyBackend
supabase status
```
*(Nếu chưa chạy, khởi động bằng lệnh `supabase start`)*

**Bước 2 — Chạy toàn bộ 23 ca kiểm thử bảo mật Backend:**
```powershell
pytest tests\security -v
```
Kết quả kỳ vọng: `23 passed`.

**Chạy riêng 1 file hoặc 1 ca kiểm thử cụ thể:**
```powershell
# Chạy riêng file kiểm thử IDOR & RBAC
pytest tests\security\test_authorization_idor_rbac.py -v

# Chạy riêng 1 hàm test theo từ khóa (-k)
pytest tests\security -k "pii_masked" -v
```

### 5.2. Chạy kiểm thử bảo mật Mobile

Không cần bật Docker hay Emulator:
```powershell
cd D:\HocBai\Nam5_Ki1\anToanBaoMatDiDong\bodify\BodifyUI
flutter test test/security -r expanded
```
Kết quả kỳ vọng: `+12: All tests passed!`.

**Chạy riêng 1 file hoặc 1 ca cụ thể:**
```powershell
# Chạy riêng file khóa sinh trắc học
flutter test test/security/biometric_lock_security_test.dart -r expanded

# Chạy riêng 1 test theo tên
flutter test test/security --plain-name "clock is rolled back"
```

### 5.3. Lỗi thường gặp khi chạy
- **`Connection refused` ở cổng `54321` hoặc `54322` khi chạy `pytest`**: Supabase Local chưa chạy. Chạy `supabase start` rồi chạy lại `pytest`.
- **Dữ liệu test cũ bị sót nếu nhấn `Ctrl+C` giữa chừng**: Không cần xóa tay; chỉ cần chạy lại `pytest tests\security` một lần nữa, fixture `clean_slate` sẽ tự động dọn sạch mọi tài khoản `pytest-%` trước khi chạy test mới.

---

## 6. Câu hỏi vấn đáp thường gặp (Q&A)

1. **Hỏi: Tại sao khi kiểm thử IDOR (`stranger` truy cập giáo án của `owner`), server trả `404 Not Found` thay vì `403 Forbidden`?**
   - **Đáp:** Nếu trả `403`, kẻ tấn công sẽ biết chắc ID đó **có tồn tại** trong hệ thống (rò rỉ thông tin về số lượng/sự tồn tại của tài nguyên). Trả `404` giúp che giấu hoàn toàn việc tài nguyên đó thuộc về người khác hay không tồn tại.

2. **Hỏi: Tại sao phải dùng PostgreSQL Role `bodify_pii_masked` để che PII thay vì chỉ viết hàm `mask_email()` trong Python?**
   - **Đáp:** Nếu chỉ che ở tầng Python, chỉ cần một lập trình viên quên gọi hàm che ở một endpoint admin mới là lộ toàn bộ dữ liệu. Khi ép bằng PostgreSQL Role (`fail-closed`), ngay cả khi code Python lỡ `SELECT` nhầm bảng gốc `auth.users` hay `user_profiles`, chính PostgreSQL sẽ từ chối truy vấn (`permission denied`).

3. **Hỏi: `aal1` và `aal2` trong kiểm thử Admin MFA nghĩa là gì?**
   - **Đáp:** Đây là **Authenticator Assurance Level** theo chuẩn NIST/Supabase Auth. `aal1` là phiên chỉ mới đăng nhập bằng 1 yếu tố (mật khẩu); `aal2` là phiên đã xác thực thêm yếu tố thứ 2 (mã TOTP 6 số). Toàn bộ API `/admin/*` đều yêu cầu `aal2`.

4. **Hỏi: Tại sao khóa sinh trắc học phải kiểm tra trường hợp lùi đồng hồ (`-10 phút`)?**
   - **Đáp:** Nếu tính thời gian ở nền bằng `now - pausedAt >= 5 phút` mà không kiểm tra `elapsed < 0`, kẻ gian có thể chỉnh lùi giờ hệ thống trên điện thoại trước khi mở lại app để vượt qua cơ chế tự khóa sau 5 phút.

5. **Hỏi: Quá trình kiểm thử có phát hiện lỗ hổng thực tế nào không?**
   - **Đáp:** Có. Phát hiện **`FINDING-01`** (ghi chi tiết tại Mục 8.2 của [BAO_CAO_KIEM_THU_BAO_MAT.md](file:///d:/HocBai/Nam5_Ki1/anToanBaoMatDiDong/bodify/BAO_CAO_KIEM_THU_BAO_MAT.md)): schema `ProfileUpdate` vẫn cho phép client truyền trường `avatar_url` qua `PUT /api/v1/profile`, có thể bị lợi dụng ghi đè đường dẫn storage key sang ảnh của người khác. Khuyến nghị là xóa bỏ `avatar_url` khỏi `ProfileUpdate` và chỉ cho cập nhật ảnh qua `POST/DELETE /profile/avatar`.
