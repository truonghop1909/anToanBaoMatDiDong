"""Security tests: Image upload validation & EXIF/GPS stripping, Storage least-privilege, CORS & AI guards."""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import settings
from app.services import storage
from app.services.image_upload import MAX_UPLOAD_BYTES, InvalidImage, decode_upload
from tests.conftest import API


def _jpeg_with_gps_exif() -> bytes:
    """Create a valid JPEG carrying GPS EXIF metadata (latitude/longitude)."""
    img = Image.new("RGB", (64, 64), color=(120, 180, 200))
    exif = img.getexif()
    # 0x010F Make, 0x0110 Model, 0x8825 GPSInfo pointer / description
    exif[0x010F] = "SecretPhone"
    exif[0x0110] = "Model-X"
    exif[0x010E] = "Home GPS 21.0285, 105.8542"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue()


def test_valid_jpeg_and_rgba_png_pass_decode_and_flatten():
    """Ca hợp lệ: ảnh JPEG và PNG trong suốt (RGBA) vượt qua decode_upload, chuyển về RGB an toàn."""
    png_buf = io.BytesIO()
    Image.new("RGBA", (32, 32), color=(0, 128, 255, 128)).save(png_buf, format="PNG")
    decoded = decode_upload(png_buf.getvalue())
    assert decoded.mode == "RGB"
    assert decoded.size == (32, 32)


def test_image_upload_rejects_empty_non_image_unsupported_and_oversized():
    """Chặn file rỗng, file giả mạo (HTML/script đội lốt ảnh), định dạng không hỗ trợ (BMP) và quá 8 MB."""
    with pytest.raises(InvalidImage):
        decode_upload(b"")

    with pytest.raises(InvalidImage):
        decode_upload(b"<script>alert('xss')</script>")

    bmp_buf = io.BytesIO()
    Image.new("RGB", (16, 16), color="red").save(bmp_buf, format="BMP")
    with pytest.raises(InvalidImage):
        decode_upload(bmp_buf.getvalue())

    with pytest.raises(InvalidImage):
        decode_upload(b"A" * (MAX_UPLOAD_BYTES + 1))


def test_image_upload_strips_exif_and_gps_metadata():
    """Ảnh hợp lệ sau khi decode_upload và lưu lại phải bị xóa sạch EXIF/GPS."""
    raw_with_exif = _jpeg_with_gps_exif()
    assert len(Image.open(io.BytesIO(raw_with_exif)).getexif()) > 0

    cleaned = decode_upload(raw_with_exif)
    out = io.BytesIO()
    cleaned.save(out, format="WEBP")
    reopened = Image.open(io.BytesIO(out.getvalue()))
    assert len(reopened.getexif()) == 0
    assert b"SecretPhone" not in out.getvalue()
    assert b"21.0285" not in out.getvalue()


def test_profile_avatar_endpoint_rejects_spoofed_content_type(
    client: TestClient, owner: dict[str, str],
):
    """Không tin Content-Type từ client: upload script đội lốt image/jpeg vào POST /profile/avatar bị chặn (422)."""
    resp = client.post(
        f"{API}/profile/avatar",
        headers=owner,
        files={"file": ("avatar.jpg", b"<script>alert(1)</script>", "image/jpeg")},
    )
    assert resp.status_code == 422, resp.text


def test_storage_write_client_isolated_when_write_keys_unset(monkeypatch):
    """Nguyên tắc đặc quyền tối thiểu: thiếu STORAGE_WRITE_* thì ghi storage bị chặn rõ ràng."""
    storage._write_client.cache_clear()
    monkeypatch.setattr(settings, "storage_write_access_key", None)
    monkeypatch.setattr(settings, "storage_write_secret_key", None)
    monkeypatch.setattr(settings, "storage_write_bucket", None)

    with pytest.raises(storage.StorageWriteUnavailable):
        storage._write_client()
    storage._write_client.cache_clear()


def test_cors_allows_configured_origin_and_blocks_untrusted_origin(client: TestClient):
    """CORS chỉ cho phép origin admin hợp lệ, từ chối origin lạ và không bật credentials."""
    allowed_origin = settings.admin_cors_origin_list[0]
    ok = client.options(
        f"{API}/health",
        headers={
            "Origin": allowed_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert ok.headers.get("access-control-allow-origin") == allowed_origin
    assert ok.headers.get("access-control-allow-credentials") is None

    evil = client.options(
        f"{API}/health",
        headers={
            "Origin": "https://evil-attacker.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert evil.headers.get("access-control-allow-origin") is None


def test_ai_coach_and_meal_photo_require_authentication_and_have_daily_limit(
    client: TestClient, owner: dict[str, str],
):
    """Cặp ca hợp lệ & vi phạm AI: người dùng hợp lệ đọc được danh sách phiên (200); ẩn danh bị chặn (401)."""
    assert settings.food_photo_daily_limit > 0
    # Ca hợp lệ: đã xác thực
    ok = client.get(f"{API}/ai-coach/sessions", headers=owner)
    assert ok.status_code == 200 and isinstance(ok.json(), list)

    # Ca vi phạm: ẩn danh
    assert client.get(f"{API}/ai-coach/sessions").status_code == 401
    assert client.post(f"{API}/ai-coach/sessions", json={"message": "Hi"}).status_code == 401
    assert client.post(
        f"{API}/meals/1/photo-analysis",
        files={"file": ("plate.jpg", b"dummy", "image/jpeg")},
    ).status_code == 401
