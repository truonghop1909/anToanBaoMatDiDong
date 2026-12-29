# BÁO CÁO THỰC NGHIỆM VÀ KIỂM THỬ BẢO MẬT — ỨNG DỤNG DI ĐỘNG BODIFY

**Môn học:** An toàn và bảo mật trong phát triển ứng dụng di động (CT7)  
**Ngày thực hiện:** 29/12/2026  
**Phạm vi kiểm thử:** Ứng dụng di động Flutter (`BodifyUI`) và máy chủ API FastAPI + Supabase (`BodifyBackend`)  
**Chuẩn tham chiếu:** OWASP MASVS v2.1 [1], OWASP API Security Top 10:2023 [2], RFC 7519 [3], RFC 6238 [4]

---

## 1. Môi trường kiểm thử

Toàn bộ các ca kiểm thử được thực thi tự động trên môi trường thực nghiệm hoàn chỉnh (CSDL PostgreSQL và máy chủ xác thực GoTrue chạy thật qua Supabase Local trên Docker, không mock CSDL ở tầng kiểm thử tích hợp Backend), nhằm đảm bảo phản ánh đúng hành vi của ràng buộc SQL, Row Level Security (RLS), vai trò PostgreSQL (`bodify_pii_masked`) và vòng đời phiên đăng nhập.

**Bảng 1.** Thông số môi trường và công cụ kiểm thử thực nghiệm.

| STT | Thành phần | Phiên bản / Cấu hình thực nghiệm |
| :-: | --- | --- |
| 1 | Hệ điều hành máy chủ kiểm thử | Windows 11 (PowerShell 5.1) |
| 2 | Môi trường Backend | Python `3.12.10`, FastAPI `0.141.1`, SQLAlchemy `2.0.52`, PyJWT `2.13.0`, Pillow `12.3.0` |
| 3 | Công cụ kiểm thử Backend | `pytest 9.1.1`, FastAPI `TestClient`, thư mục `BodifyBackend/tests/security/` |
| 4 | CSDL & Xác thực tích hợp | Supabase Local trên Docker Engine `29.10.2` (PostgreSQL 17 cổng `54322`, GoTrue Auth cổng `54321`, Studio cổng `54323`) |
| 5 | Môi trường & Công cụ kiểm thử Mobile | Flutter SDK (`flutter test`, `flutter_test`), Android SDK API 37, máy ảo Android `Pixel_7` (API ≥ 26), thư mục `BodifyUI/test/security/` |

---

## 2. Dữ liệu kiểm thử đầu vào

Để kiểm thử bao phủ cả luồng nghiệp vụ hợp lệ lẫn kịch bản tấn công vi phạm mà không làm bẩn dữ liệu sản xuất, dữ liệu kiểm thử được chuẩn bị như trình bày tại **Bảng 2**. Các tài khoản tự động sinh trong `pytest` mang tiền tố `pytest-` và được fixture `clean_slate` dọn sạch trước và sau mỗi phiên chạy.

**Bảng 2.** Tập dữ liệu kiểm thử đầu vào trên Backend và Mobile.

| Nhóm dữ liệu | Chi tiết dữ liệu đầu vào | Mục đích kiểm thử |
| --- | --- | --- |
| **Tài khoản người dùng demo** | `demo@bodify.com` / `Bodify123!` (41 buổi tập, 687 sets, 221 PR, 8 thành tích, 12 mốc cân nặng, 3 bữa ăn, 7 ngày Health Connect) | Phục vụ demo trực tiếp trên Android Emulator và đối chiếu dữ liệu thực tế. |
| **Tài khoản động (`pytest`)** | `owner` (`user`), `stranger` (`user`), `staff` (`admin` + quyền giới hạn / 13 quyền + MFA `aal2`), `superadmin` (`superadmin` + MFA `aal2`) | Kiểm thử cô lập sở hữu (IDOR), leo thang đặc quyền, MFA TOTP (`aal1` ↔ `aal2`), RBAC và PII Masking. |
| **Danh mục hệ thống** | 704 bài tập (703 bản dịch EN + 703 VI, 46 bài tập AI Camera), 24 nhóm cơ, 25 thiết bị, 30 món ăn/thực phẩm Việt Nam, 10 thành tích | Đảm bảo truy vấn tìm kiếm tiếng Việt không dấu (`unaccent`), giáo án và nhật ký dinh dưỡng chạy đúng với dữ liệu thực. |
| **Payload tấn công (Ca vi phạm)** | JWT `alg: none`, JWT ký giả `HS256`, mật khẩu sai, `role="superadmin"` trong `PUT /profile`, file `<script>alert(1)</script>` gắn `Content-Type: image/jpeg`, ảnh BMP, buffer `> 8 MB`, ảnh JPEG nhúng thẻ EXIF/GPS (`21.0285, 105.8542`), origin `https://evil-attacker.example` | Đánh giá khả năng phòng thủ của ứng dụng trước các kịch bản tấn công phổ biến theo OWASP [1], [2]. |
| **Dữ liệu giả lập Mobile** | Token plaintext lưu sẵn trong `SharedPreferences`, đồng hồ hệ thống giả lập dịch chuyển `+4p59s`, `+5p00s`, `-10p00s`, mã lỗi sinh trắc học (`userCanceled`, `biometricLockout`) | Kiểm thử migrate token, khóa sinh trắc học tự động và phòng chống lùi đồng hồ thiết bị. |

---

## 3. Tổng hợp kết quả kiểm thử

Tổng cộng **35 ca kiểm thử tự động** đã được xây dựng và thực thi, bao phủ đầy đủ cả **ca hợp lệ** (xác nhận chức năng nghiệp vụ hoạt động đúng với chủ thể có quyền) và **ca vi phạm** (xác nhận hệ thống từ chối truy cập/thao tác trái phép và bảo toàn trạng thái dữ liệu).

**Bảng 3.** Thống kê kết quả thực thi bộ kiểm thử bảo mật.

| Phân hệ | File kiểm thử | Tổng số ca | Ca hợp lệ | Ca vi phạm | Cặp hợp lệ & vi phạm | Đạt (PASS) | Thất bại (FAIL) | Tỷ lệ đạt |
| --- | --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **Backend** | `test_auth_jwt_session.py` | 9 | 1 | 6 | 2 | 9 | 0 | 100% |
| **Backend** | `test_authorization_idor_rbac.py` | 5 | 1 | 1 | 3 | 5 | 0 | 100% |
| **Backend** | `test_pii_masking_db.py` | 2 | 0 | 1 | 1 | 2 | 0 | 100% |
| **Backend** | `test_upload_storage_cors_ai.py` | 7 | 1 | 4 | 2 | 7 | 0 | 100% |
| **Mobile** | `token_storage_security_test.dart` | 3 | 3 | 0 | 0 | 3 | 0 | 100% |
| **Mobile** | `biometric_lock_security_test.dart` | 4 | 0 | 0 | 4 | 4 | 0 | 100% |
| **Mobile** | `mobile_config_security_test.dart` | 5 | 5 | 0 | 0 | 5 | 0 | 100% |
| **Tổng cộng** | **7 file** | **35** | **11** | **12** | **12** | **35** | **0** | **100%** |

---

## 4. Chi tiết các ca kiểm thử bảo mật — Backend (`BodifyBackend/tests/security/`)

### 4.1. Nhóm Xác thực, JWT & Quản lý phiên (`test_auth_jwt_session.py`)

**Bảng 4.** Chi tiết kết quả kiểm thử Xác thực, JWT và Quản lý phiên (9/9 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế & Trạng thái dữ liệu sau thao tác | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-BE-01` | **Hợp lệ** | Luồng xác thực chuẩn (API2 [2]) | Đăng ký tài khoản mới, gọi `GET /auth/me`, đăng nhập `POST /auth/login` và làm mới token `POST /auth/refresh`. | Tất cả trả `200`/`201`, token mới gọi `/auth/me` thành công. | Đúng mong đợi (`200`). **Trạng thái DB:** có đủ bản ghi tương ứng ở `auth.users` và `public.user_profiles` với `role = 'user'`. | **PASS** |
| `SEC-BE-02` | **Vi phạm** | Xác thực Bearer Token (API2 [2]) | Gọi `GET /auth/me` khi không có header, dùng `Basic auth`, hoặc chuỗi Bearer sai định dạng (`a.b.c`). | Từ chối toàn bộ bằng mã `401 Unauthorized`. | Tất cả 5 biến thể đều trả `401`. Không có dữ liệu nào bị đọc hoặc thay đổi. | **PASS** |
| `SEC-BE-03` | **Vi phạm** | Chống giả mạo thuật toán JWT (RFC 7519 [3]) | Tự tạo JWT với `alg: none` và JWT ký `HS256` bằng secret giả gửi lên `/auth/me`. | Bị từ chối (`401`) do server ghim cứng `ES256`/`RS256` xác minh qua JWKS. | Cả 2 token giả mạo đều trả `401`. | **PASS** |
| `SEC-BE-04` | **Cặp hợp lệ & vi phạm** | Thu hồi phiên tức thì khi Logout (API2 [2]) | Gọi `/auth/me` với JWT hợp lệ (`200`), gọi `POST /auth/logout` (`204`), sau đó dùng lại chính JWT vừa đăng xuất. | Sau khi logout, JWT cũ lập tức bị từ chối (`401`). | Đúng mong đợi (`200` → `204` → `401`). **Trạng thái DB:** phiên bị thu hồi trong `auth.sessions`, không đợi hết hạn token 1 giờ. | **PASS** |
| `SEC-BE-05` | **Vi phạm** | Chặn tài khoản bị khóa tức thì (API2 [2]) | Đặt `auth.users.banned_until` ở tương lai (+7 ngày) khi người dùng vẫn giữ JWT còn hạn rồi gọi `/auth/me`. | Bị chặn ngay lập tức (`401`). | Trả `401` ngay trên request đầu tiên sau khi cập nhật `banned_until`. | **PASS** |
| `SEC-BE-06` | **Vi phạm** | Chống Account Enumeration (API2 [2]) | Gọi `POST /auth/forgot-password` cho 1 email đã đăng ký và 1 email ngẫu nhiên không tồn tại. | Cả hai trả cùng mã `202 Accepted` và nội dung JSON giống hệt nhau. | Cả hai trả `202` với cùng thông điệp chung, không tiết lộ email tồn tại. | **PASS** |
| `SEC-BE-07` | **Cặp hợp lệ & vi phạm** | Xác thực lại khi đổi mật khẩu (API2 [2]) | Gọi `PUT /auth/password` với mật khẩu cũ sai (`401`), sau đó với mật khẩu cũ đúng (`204`); thử dùng lại token cũ và mật khẩu cũ. | Sai mật khẩu cũ → `401`; đúng → `204`, hủy phiên cũ, đăng nhập lại chỉ được với mật khẩu mới. | Đúng mong đợi. **Trạng thái DB/Auth:** hash mật khẩu cập nhật ở GoTrue, phiên cũ bị vô hiệu hóa (`401`), login mật khẩu cũ thất bại (`401`), login mật khẩu mới thành công (`200`). | **PASS** |
| `SEC-BE-08` | **Vi phạm** | Xác thực lại khi đổi email (API2 [2]) | Gọi `PUT /auth/email` kèm mật khẩu hiện tại không đúng. | Bị từ chối (`401`), email tài khoản không thay đổi. | Trả `401`. Email trong `auth.users` giữ nguyên. | **PASS** |
| `SEC-BE-09` | **Vi phạm** | An toàn điểm cuối OAuth (API2 [2]) | Gọi `/auth/oauth/unknown-provider/url` và gọi `/auth/oauth/complete` thiếu token hoặc token giả. | Provider lạ → `404`; thiếu/sai token → `401`. | Trả đúng `404` và `401`; không tạo profile mồ côi trong DB. | **PASS** |

### 4.2. Nhóm Phân quyền, IDOR, MFA & RLS (`test_authorization_idor_rbac.py`)

**Bảng 5.** Chi tiết kết quả kiểm thử Phân quyền, IDOR, Admin MFA và RLS (5/5 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế & Trạng thái dữ liệu sau thao tác | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-BE-10` | **Cặp hợp lệ & vi phạm** | Cô lập quyền sở hữu / Chống IDOR (API1 [2]) | `owner` xem/sửa giáo án thành công (`200`); `stranger` thử xem/sửa/xóa giáo án, ngày tập, chỉ số cơ thể, bữa ăn và phân tích ảnh của `owner`; sau đó `owner` tự xóa dữ liệu của mình. | Mọi thao tác của `stranger` trả `404 Not Found`; thao tác của `owner` trả `200`/`204`. | Đúng mong đợi. **Trạng thái DB sau tấn công:** `workout_plans.name = 'Owner Updated Plan'`, `meals.name = 'Bữa riêng tư'` và bản ghi `body_metrics` vẫn nguyên vẹn 100%, chỉ bị xóa khi `owner` thực hiện. | **PASS** |
| `SEC-BE-11` | **Vi phạm** | Chống Mass Assignment leo thang đặc quyền (API3 [2]) | Tài khoản `user` gửi kèm `"role": "superadmin"` trong body `PUT /api/v1/profile`. | Trường `role` bị loại bỏ bởi schema `ProfileUpdate`, quyền không thay đổi. | API `/auth/me` trả `role = "user"`. **Trạng thái DB:** `SELECT role FROM user_profiles` xác nhận vẫn là `'user'`. | **PASS** |
| `SEC-BE-12` | **Cặp hợp lệ & vi phạm** | Bắt buộc MFA TOTP (`aal2`) cho Admin (RFC 6238 [4]) | User thường gọi `/admin/*`; admin chỉ có mật khẩu (`aal1`) gọi `/admin/analytics/overview`; đăng ký MFA (`POST /admin/mfa/enroll`); xác thực mã TOTP 6 số nâng lên `aal2`; đăng nhập lại (`aal1`) thử thêm/xóa factor. | User thường → `403`; admin `aal1` → `403` (`mfa_enroll_required`/`mfa_verify_required`); QR dạng `data:image/svg+xml;base64,...`; `aal2` → `200`; thêm/xóa factor ở `aal1` → `403`. | Toàn bộ luồng hợp lệ và vi phạm hoạt động chính xác. **Trạng thái DB:** yếu tố MFA đã xác minh được lưu tại `auth.mfa_factors` và không thể bị xóa ở phiên `aal1`. | **PASS** |
| `SEC-BE-13` | **Cặp hợp lệ & vi phạm** | Phân quyền chi tiết RBAC & Superadmin (API5 [2]) | Cấp cho `staff` vai trò chỉ chứa quyền `foods.view`; thử gọi `/admin/foods`, `/admin/users`, `/admin/analytics/overview`, `/admin/exercises` và `POST /admin/roles`. | `/admin/foods` → `200`; các route ngoài quyền → `403 permission_denied`; quản lý roles → `403 superadmin_required`. | Đúng mong đợi. Không có role trái phép nào được ghi vào bảng `admin_roles`. | **PASS** |
| `SEC-BE-14` | **Hợp lệ** | Row Level Security ở tầng CSDL [8] | Kiểm tra cờ `pg_class.relrowsecurity` trên 4 bảng phân quyền `permissions`, `admin_roles`, `admin_role_permissions`, `user_admin_roles`. | Cả 4 bảng đều bật `relrowsecurity = true` (chặn truy cập PostgREST `anon`/`authenticated`). | Cả 4/4 bảng đều trả `relrowsecurity = True`. | **PASS** |

### 4.3. Nhóm Che giấu PII ở tầng Database (`test_pii_masking_db.py`)

**Bảng 6.** Chi tiết kết quả kiểm thử che giấu dữ liệu cá nhân (PII Masking) ở tầng PostgreSQL (2/2 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế & Trạng thái dữ liệu sau thao tác | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-BE-15` | **Cặp hợp lệ & vi phạm** | Che giấu PII theo cấp quản trị (API3 [2]) | Admin thường (giữ đủ 13 quyền) xem chi tiết và tìm kiếm người dùng theo chuỗi con bị che của email; đối chiếu với `superadmin` xem cùng người dùng. | Admin thường chỉ thấy `xx***@domain`, `Trần B***`, `date_of_birth = None`, `avatar_url = None`, tìm chuỗi ẩn không thấy; `superadmin` thấy đầy đủ (`pii_masked = False`). | Đúng mong đợi. Dữ liệu gốc trong DB vẫn nguyên vẹn cho `superadmin` nhưng bị che hoàn toàn ở lớp truy vấn đối với admin thường. | **PASS** |
| `SEC-BE-16` | **Vi phạm** | Ép buộc fail-closed bằng PostgreSQL Role | Chuyển phiên DB sang `SET LOCAL ROLE bodify_pii_masked` rồi thử chạy SQL đọc trực tiếp `auth.users`, `public.user_profiles`, `public.chat_messages` và `UPDATE public.user_profiles`. | PostgreSQL từ chối toàn bộ bằng lỗi `ProgrammingError` (`permission denied`). | Cả 4 câu lệnh SQL đều ném `ProgrammingError` và bị rollback an toàn. | **PASS** |

### 4.4. Nhóm Upload ảnh, EXIF/GPS, Storage, CORS & AI (`test_upload_storage_cors_ai.py`)

**Bảng 7.** Chi tiết kết quả kiểm thử Upload, EXIF/GPS, Storage, CORS và AI (7/7 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế & Trạng thái dữ liệu sau thao tác | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-BE-17` | **Hợp lệ** | Giải mã ảnh hợp lệ (PNG trong suốt RGBA) | Đưa ảnh PNG RGBA `32x32` hợp lệ vào hàm `decode_upload()`. | Chấp nhận, ghép nền trắng (flatten alpha) và trả ảnh `RGB` `32x32`. | Trả về đối tượng ảnh `mode = 'RGB'`, `size = (32, 32)`. | **PASS** |
| `SEC-BE-18` | **Vi phạm** | Chặn tệp tải lên độc hại / quá khổ (API4 [2]) | Gửi file rỗng, payload `<script>alert('xss')</script>`, ảnh BMP và chuỗi byte `> 8 MB` vào `decode_upload()`. | Tất cả đều bị chặn bằng ngoại lệ `InvalidImage`. | Cả 4 trường hợp vi phạm đều ném `InvalidImage`. | **PASS** |
| `SEC-BE-19` | **Vi phạm** | Xóa sạch siêu dữ liệu EXIF / tọa độ GPS | Tạo ảnh JPEG nhúng tên thiết bị `SecretPhone` và tọa độ `21.0285, 105.8542` trong EXIF, đưa qua `decode_upload()` và lưu WebP. | Ảnh đầu ra có `len(exif) == 0`, không còn chuỗi nhạy cảm trong luồng byte. | Xác nhận ảnh đầu vào có EXIF (`> 0`), ảnh đầu ra sạch hoàn toàn (`0` thẻ EXIF, không chứa chuỗi GPS/thiết bị). | **PASS** |
| `SEC-BE-20` | **Vi phạm** | Chống giả mạo `Content-Type` ở API upload | Gửi `POST /api/v1/profile/avatar` với `Content-Type: image/jpeg` nhưng nội dung là `<script>alert(1)</script>`. | Không tin `Content-Type`, trả `422 Unprocessable Content`. | Trả `422`. **Trạng thái DB:** `user_profiles.avatar_url` không bị ghi đè. | **PASS** |
| `SEC-BE-21` | **Vi phạm** | Tách quyền đọc/ghi Object Storage | Bỏ trống các biến `STORAGE_WRITE_*` rồi gọi `storage._write_client()`. | Ném lỗi `StorageWriteUnavailable`, không fallback dùng khóa đọc catalog. | Ném đúng `StorageWriteUnavailable`. | **PASS** |
| `SEC-BE-22` | **Cặp hợp lệ & vi phạm** | Chính sách CORS nghiêm ngặt (API8 [2]) | Gửi preflight `OPTIONS /api/v1/health` từ origin quản trị (`http://localhost:5173`) và origin lạ (`https://evil-attacker.example`). | Origin hợp lệ được phản hồi `Access-Control-Allow-Origin` và không bật `Allow-Credentials`; origin lạ bị từ chối. | Đúng mong đợi cho cả 2 origin. | **PASS** |
| `SEC-BE-23` | **Cặp hợp lệ & vi phạm** | Bảo vệ & giới hạn chi phí AI (API4 [2]) | Kiểm tra `food_photo_daily_limit > 0`; gọi `GET /ai-coach/sessions` với tài khoản hợp lệ (`200`); gọi `/ai-coach/sessions` và `/meals/1/photo-analysis` không kèm token (`401`). | Người dùng hợp lệ trả `200 []`; người gọi ẩn danh bị chặn `401`. | Đúng mong đợi (`food_photo_daily_limit = 5`, `owner` → `200`, ẩn danh → `401`). | **PASS** |

---

## 5. Chi tiết các ca kiểm thử bảo mật — Mobile (`BodifyUI/test/security/`)

### 5.1. Lưu trữ Token mã hóa (`token_storage_security_test.dart`)

**Bảng 8.** Chi tiết kết quả kiểm thử lưu trữ token phía thiết bị (3/3 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế & Trạng thái lưu trữ sau thao tác | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-MB-01` | **Hợp lệ** | Migrate token cũ từ `SharedPreferences` (MASVS-STORAGE-1 [1], [6]) | Đặt sẵn `access_token` và `refresh_token` bản rõ trong `SharedPreferences`, gọi `readAccessToken()`. | Chuyển cả 2 token vào `FlutterSecureStorage` và xóa bản rõ cũ. | Đọc được đủ 2 token. **Trạng thái bộ nhớ:** `SharedPreferences` trả `null` cho cả 2 khóa; `FlutterSecureStorage` giữ cả 2 khóa. | **PASS** |
| `SEC-MB-02` | **Hợp lệ** | Lưu phiên mới chỉ trong kho mã hóa (MASVS-STORAGE-1 [1]) | Gọi `TokenStorage.save()` với phiên JWT mới. | Chỉ ghi vào `FlutterSecureStorage`, tuyệt đối không ghi vào `SharedPreferences`. | **Trạng thái bộ nhớ:** `SharedPreferences` trống (`null`), `FlutterSecureStorage` đọc khớp chính xác token đã lưu. | **PASS** |
| `SEC-MB-03` | **Hợp lệ** | Xóa sạch dấu vết phiên khi đăng xuất (MASVS-STORAGE-2 [1]) | Gọi `TokenStorage.clear()` khi cả hai kho lưu trữ đều đang có token. | Xóa đồng thời ở cả `FlutterSecureStorage` và `SharedPreferences`. | **Trạng thái bộ nhớ:** toàn bộ khóa ở cả 2 kho đều trở về `null`. | **PASS** |

### 5.2. Khóa sinh trắc học (`biometric_lock_security_test.dart`)

**Bảng 9.** Chi tiết kết quả kiểm thử cơ chế khóa sinh trắc học (4/4 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế & Trạng thái ứng dụng sau thao tác | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-MB-04` | **Cặp hợp lệ & vi phạm** | Khóa khi khởi động & giữ khóa khi lỗi quét (MASVS-AUTH-2 [1]) | Khởi chạy app khi khóa đang bật; giả lập lỗi `biometricLockout`, sau đó quét thành công. | Khởi động ở trạng thái `locked = true`; lỗi lockout vẫn giữ khóa; quét đúng mới mở. | `locked`: `true` → `true` (`lockedOut`) → `false` (`success`). | **PASS** |
| `SEC-MB-05` | **Cặp hợp lệ & vi phạm** | Tự khóa sau 5 phút & chống lùi đồng hồ (MASVS-AUTH-2 [1]) | Đưa app xuống nền `4p59s` (hợp lệ), `5p00s` (quá hạn), và giả lập chỉnh lùi đồng hồ `-10 phút` (vi phạm). | Dưới 5 phút giữ mở; đủ 5 phút tự khóa; lùi đồng hồ lập tức khóa. | Trạng thái `locked`: `false` (`4p59s`) → `true` (`5p00s`) → `true` (`-10p`). | **PASS** |
| `SEC-MB-06` | **Cặp hợp lệ & vi phạm** | Xác thực lại khi bật/tắt khóa (MASVS-AUTH-2 [1]) | Thử bật khóa khi hủy quét (`userCanceled`), bật thành công, sau đó thử tắt khóa khi hủy quét rồi tắt thành công. | Không thể bật hay tắt khóa nếu không vượt qua bước xác thực. | Trạng thái `enabled` trong bộ nhớ chỉ thay đổi khi kết quả xác thực là `BiometricResult.success`. | **PASS** |
| `SEC-MB-07` | **Cặp hợp lệ & vi phạm** | Chặn tương tác nền & nút Back khi khóa (MASVS-PLATFORM [1]) | Render `BiometricLockGate` bọc màn hình nhạy cảm; kiểm tra `ExcludeSemantics`, `ExcludeFocus` và gọi `didPopRoute()`. | Phủ màn hình `BiometricLockView`, chặn đọc/focus màn hình dưới, nút Back gọi `SystemNavigator.pop`. | Cả `ExcludeSemantics.excluding` và `ExcludeFocus.excluding` đều là `true`; `didPopRoute()` trả `true` và phát tín hiệu `SystemNavigator.pop`. | **PASS** |

### 5.3. Cấu hình mạng, Quyền hệ thống, Obfuscation & Không lộ bí mật (`mobile_config_security_test.dart`)

**Bảng 10.** Chi tiết kết quả kiểm thử cấu hình tĩnh và làm cứng ứng dụng Android (5/5 PASS).

| Mã TC | Loại ca | Hạng mục & Chuẩn | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế | Đánh giá |
| --- | :-: | --- | --- | --- | --- | :-: |
| `SEC-MB-08` | **Hợp lệ** | Bắt buộc HTTPS mặc định (MASVS-NETWORK-1 [1]) | Kiểm tra URL mặc định `ApiConfig.baseUrl`. | Bắt đầu bằng `https://`. | Khớp `https://bodifybackend-production.up.railway.app`. | **PASS** |
| `SEC-MB-09` | **Hợp lệ** | Cấu hình Network Security Config [5] | Phân tích `network_security_config.xml`. | Không bật cleartext toàn cục; chỉ cho phép HTTP với `10.0.2.2`, `127.0.0.1`, `localhost`. | Tập domain cleartext đúng bằng `{'10.0.2.2', '127.0.0.1', 'localhost'}`. | **PASS** |
| `SEC-MB-10` | **Hợp lệ** | Quyền tối thiểu trong `AndroidManifest.xml` (MASVS-PLATFORM-1 [1]) | Kiểm tra khai báo `networkSecurityConfig`, `USE_BIOMETRIC`, quyền Health Connect và camera. | Có `networkSecurityConfig`, `USE_BIOMETRIC`, Health Connect chỉ đọc (không có `WRITE_*`), camera `required="false"`. | Toàn bộ khai báo trong `AndroidManifest.xml` khớp yêu cầu. | **PASS** |
| `SEC-MB-11` | **Hợp lệ** | Làm rối mã & thu gọn APK Release (MASVS-RESILIENCE [1], [7]) | Kiểm tra `android/app/build.gradle` và `scripts/build-release.ps1`. | Có `minifyEnabled = true`, `shrinkResources = true`, `--obfuscate`, `--split-debug-info`. | Tất cả các cờ bảo vệ bản release đều hiện diện. | **PASS** |
| `SEC-MB-12` | **Hợp lệ** | Không hardcode secret key trong mã nguồn (MASVS-STORAGE [1]) | Quét biểu thức chính quy toàn bộ tệp `.dart` trong `BodifyUI/lib/`. | Không có `GEMINI_API_KEY`, `AIzaSy...`, `sb_secret_...`, `SUPABASE_SECRET_KEY`, `STORAGE_SECRET_KEY`. | 0 chuỗi bí mật phát hiện trên toàn bộ thư mục `lib/`. | **PASS** |

---

## 6. Minh chứng thực nghiệm

### 6.1. Log thực thi thực tế bộ kiểm thử Backend (`pytest`)

```text
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.1.1, pluggy-1.7.0
rootdir: D:\HocBai\Nam5_Ki1\anToanBaoMatDiDong\bodify\BodifyBackend
configfile: pytest.ini
plugins: anyio-4.16.0
collected 23 items

tests\security\test_auth_jwt_session.py .........                        [ 39%]
tests\security\test_authorization_idor_rbac.py .....                     [ 60%]
tests\security\test_pii_masking_db.py ..                                 [ 69%]
tests\security\test_upload_storage_cors_ai.py .......                    [100%]

======================= 23 passed, 2 warnings in 25.17s =======================
```

### 6.2. Log thực thi thực tế bộ kiểm thử Mobile (`flutter test`)

```text
00:00 +0: D:/HocBai/Nam5_Ki1/anToanBaoMatDiDong/bodify/BodifyUI/test/security/mobile_config_security_test.dart: ApiConfig defaults to HTTPS production endpoint (no cleartext default)
00:00 +1: .../mobile_config_security_test.dart: network_security_config.xml allows cleartext HTTP only for local dev hosts
00:00 +2: .../mobile_config_security_test.dart: AndroidManifest enforces networkSecurityConfig, biometric and read-only health permissions
00:00 +3: .../mobile_config_security_test.dart: Release build enables R8 minification, resource shrinking and Dart obfuscation
00:00 +4: .../mobile_config_security_test.dart: No server secrets (Gemini, Supabase service_role, R2 keys) are hardcoded in lib/
00:00 +5: .../token_storage_security_test.dart: migrates legacy plaintext tokens out of SharedPreferences into secure storage
00:00 +6: .../token_storage_security_test.dart: save stores tokens only in FlutterSecureStorage, never in SharedPreferences
00:00 +7: .../token_storage_security_test.dart: clear removes tokens from both secure storage and legacy SharedPreferences
00:00 +8: .../biometric_lock_security_test.dart: starts locked when biometric lock is enabled and stays locked on failed scan
00:00 +9: .../biometric_lock_security_test.dart: relocks automatically after 5 minutes away AND when system clock is rolled back
00:00 +10: .../biometric_lock_security_test.dart: enabling and disabling biometric lock both require authentication
00:00 +11: .../biometric_lock_security_test.dart: BiometricLockGate covers child and blocks semantics & focus while locked
00:02 +12: All tests passed!
```

### 6.3. Danh mục hình ảnh minh chứng cần chèn khi xuất báo cáo Word (`.docx`)

- **Hình 1.** Ảnh chụp màn hình PowerShell chạy `pytest tests\security -v` hiển thị `23 passed`.
- **Hình 2.** Ảnh chụp màn hình PowerShell chạy `flutter test test/security -r expanded` hiển thị `+12: All tests passed!`.
- **Hình 3.** Ảnh chụp màn hình Android Emulator (`Pixel_7`) hiển thị màn hình khóa sinh trắc học `BiometricLockView` khi mở lại app.
- **Hình 4.** Ảnh chụp màn hình Supabase Studio (`http://127.0.0.1:54323`) hoặc Swagger UI (`http://localhost:8000/docs`) minh chứng trạng thái dữ liệu `auth.sessions`, RLS và phản hồi `403`/`404` khi chạy ca vi phạm.

---

## 7. Kịch bản Demo kiểm thử trực tiếp (phục vụ mục Demo 1,0 điểm)

Để đạt tối đa **1,0 điểm Demo kiểm thử** (0,5 điểm ca hợp lệ + 0,5 điểm ca vi phạm + đối chiếu trạng thái dữ liệu sau thao tác), nhóm có thể trình diễn trực tiếp 5 kịch bản tiêu biểu trong **Bảng 11**.

**Bảng 11.** Kịch bản Demo kiểm thử trực tiếp trước giảng viên.

| STT | Kịch bản demo | Thao tác ca hợp lệ (0,5đ) | Thao tác ca vi phạm (0,5đ) | Kiểm tra trạng thái dữ liệu sau thao tác |
| :-: | --- | --- | --- | --- |
| 1 | **Đăng nhập & Thu hồi JWT tức thì** | Đăng nhập `demo@bodify.com` trên Swagger/App → gọi `GET /api/v1/auth/me` trả `200`. | Gọi `POST /api/v1/auth/logout`, sau đó dán lại chính JWT cũ gọi `GET /api/v1/auth/me` → trả `401`. | Mở Supabase Studio (`auth.sessions`) xác nhận phiên đã bị xóa/vô hiệu hóa ngay lập tức. |
| 2 | **Chống IDOR (Cô lập dữ liệu)** | `demo@bodify.com` xem/sửa giáo án `Push Pull Legs` thành công (`200`). | Tạo tài khoản thứ 2 trên Swagger, lấy `plan_id` của `demo@bodify.com` gọi `PUT`/`DELETE /api/v1/workout-plans/{id}` → trả `404`. | Kiểm tra bảng `workout_plans` trên Supabase Studio xác nhận giáo án của `demo@bodify.com` không hề thay đổi. |
| 3 | **Admin MFA (`aal2`) & PII Masking** | Chạy `pytest tests/security/test_pii_masking_db.py -v` hoặc gọi `/admin/users` bằng `superadmin` (thấy email thật). | Gọi `/admin/analytics/overview` bằng admin `aal1` → `403 mfa_enroll_required`; gọi `/admin/users` bằng admin thường `aal2` → email/tên bị che `xx***@...`. | Minh chứng query trực tiếp dưới role `bodify_pii_masked` bị PostgreSQL từ chối (`permission denied`). |
| 4 | **Chống giả mạo file upload & xóa EXIF** | Tải ảnh JPEG hợp lệ lên `decode_upload` / avatar → thành công, ảnh xuất ra không còn thẻ GPS/EXIF. | Gửi file `.jpg` chứa `<script>alert(1)</script>` vào `POST /api/v1/profile/avatar` → bị từ chối `422`. | Kiểm tra bảng `user_profiles` xác nhận `avatar_url` không bị ghi đè dữ liệu độc hại. |
| 5 | **Khóa sinh trắc học trên Android Emulator** | Bật khóa sinh trắc học trong Cài đặt trên máy ảo `Pixel_7`, xác thực vân tay đúng → mở vào màn hình chính. | Nhấn Hủy / vân tay sai hoặc chỉnh lùi đồng hồ máy ảo → ứng dụng giữ nguyên màn hình khóa, bấm Back thoát app thay vì lộ màn hình bên dưới. | Chạy `flutter test test/security -r expanded` minh chứng token chỉ lưu trong `FlutterSecureStorage`. |

---

## 8. Nhận xét, Phát hiện bảo mật và Hạn chế

### 8.1. Nhận xét chung
Hệ thống kiểm soát tốt các bề mặt tấn công trọng yếu của một ứng dụng di động kết nối backend: không lưu bí mật trong APK, lưu token mã hóa phần cứng, khóa sinh trắc học có chống lùi đồng hồ, kiểm soát JWT bất đối xứng kèm trạng thái phiên theo thời gian thực, phân quyền nhiều lớp (MFA `aal2` + RBAC + RLS + PostgreSQL PII Masking) và lọc nội dung tệp tải lên kèm xóa EXIF/GPS.

### 8.2. Phát hiện bảo mật thực tế trong quá trình kiểm thử (`FINDING-01`)
- **Mô tả:** Schema `ProfileUpdate` (`BodifyBackend/app/schemas/profile.py`) vẫn cho phép client truyền trường `avatar_url: str | None` qua `PUT /api/v1/profile`, dù hệ thống đã chuyển sang quản lý ảnh đại diện qua `POST /api/v1/profile/avatar` và lưu storage key R2 (`avatar/<user_id>/<uuid>.webp`).
- **Rủi ro (Mức Trung bình – Cao):** Kẻ tấn công có thể ghi đè `user_profiles.avatar_url` thành chuỗi tùy ý (gây lỗi `500 RuntimeError` khi chưa cấu hình `STORAGE_WRITE_BUCKET`, hoặc trỏ sang storage key avatar của người dùng khác dẫn tới IDOR tầng storage khi bucket đã bật).
- **Khuyến nghị khắc phục:** Loại bỏ hoàn toàn trường `avatar_url` khỏi `ProfileUpdate`, chỉ cho phép cập nhật/xóa ảnh đại diện qua `POST /profile/avatar` và `DELETE /profile/avatar`.

### 8.3. Các giới hạn cần bổ sung trước khi phát hành chính thức
1. **Ký APK bản Release:** `BodifyUI/android/app/build.gradle` hiện đang dùng tạm `signingConfigs.debug` cho `release` — cần thay bằng keystore phát hành riêng quản lý qua CI secret.
2. **Chống chụp màn hình (`FLAG_SECURE`):** `MainActivity.kt` chưa đặt `WindowManager.LayoutParams.FLAG_SECURE` để ẩn nội dung nhạy cảm trong màn hình đa nhiệm (Recents).
3. **Certificate Pinning & Anti-tampering:** Chưa tích hợp SSL/SPKI Pinning và phát hiện môi trường root/hook (Frida) phía client.

---

## 9. Tài liệu tham khảo

1. OWASP Foundation, *Mobile Application Security Verification Standard (MASVS) v2.1.0*, https://mas.owasp.org/MASVS/
2. OWASP Foundation, *OWASP API Security Top 10 – 2023*, https://owasp.org/API-Security/editions/2023/en/0x11-t10/
3. M. Jones, J. Bradley, N. Sakimura, *JSON Web Token (JWT) — RFC 7519*, IETF, 2015, https://datatracker.ietf.org/doc/html/rfc7519
4. D. M'Raihi et al., *TOTP: Time-Based One-Time Password Algorithm — RFC 6238*, IETF, 2011, https://datatracker.ietf.org/doc/html/rfc6238
5. Android Developers, *Network Security Configuration*, https://developer.android.com/privacy-and-security/security-config
6. Flutter Community, *flutter_secure_storage — Android KeyStore & iOS Keychain Storage*, https://pub.dev/packages/flutter_secure_storage
7. Flutter Documentation, *Obfuscating Dart Code*, https://docs.flutter.dev/deployment/obfuscate
8. PostgreSQL Documentation, *Row Security Policies (RLS) & Database Roles*, https://www.postgresql.org/docs/current/ddl-rowsecurity.html
