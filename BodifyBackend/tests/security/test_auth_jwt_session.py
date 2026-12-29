"""Security tests: Authentication, JWT verification, Session revocation & Account takeover defense."""

from __future__ import annotations

import base64
import json
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.db.session import SessionLocal
from tests.conftest import API


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_valid_register_login_and_refresh_flow_succeeds(
    client: TestClient, credentials: Callable[[], dict],
):
    """Ca hợp lệ: đăng ký, đăng nhập, gọi /auth/me và refresh token đều thành công và tạo đúng bản ghi DB."""
    creds = credentials()
    me = client.get(f"{API}/auth/me", headers=creds["headers"])
    assert me.status_code == 200, me.text
    assert me.json()["user"]["email"] == creds["email"]
    assert me.json()["role"] == "user"

    login = client.post(
        f"{API}/auth/login",
        json={"email": creds["email"], "password": creds["password"]},
    )
    assert login.status_code == 200, login.text
    tokens = login.json()
    assert tokens["access_token"] and tokens["refresh_token"]

    refreshed = client.post(
        f"{API}/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200, refreshed.text
    new_access = refreshed.json()["access_token"]
    assert client.get(
        f"{API}/auth/me", headers={"Authorization": f"Bearer {new_access}"}
    ).status_code == 200

    # Kiểm tra trạng thái dữ liệu trong DB sau đăng ký
    with SessionLocal() as db:
        row = db.execute(
            text(
                "SELECT u.email, p.role FROM auth.users u "
                "JOIN public.user_profiles p ON p.user_id = u.id "
                "WHERE u.email = :e"
            ),
            {"e": creds["email"]},
        ).first()
    assert row is not None and row[0] == creds["email"] and row[1] == "user"


def test_missing_or_malformed_bearer_token_returns_401(client: TestClient):
    """Mọi route yêu cầu đăng nhập phải từ chối khi thiếu hoặc sai định dạng Bearer token."""
    for headers in (
        {},
        {"Authorization": ""},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer not-a-jwt"},
        {"Authorization": "Bearer a.b.c"},
    ):
        resp = client.get(f"{API}/auth/me", headers=headers)
        assert resp.status_code == 401, f"Expected 401 for {headers}, got {resp.status_code}"


def test_jwt_alg_none_and_hs256_forged_tokens_are_rejected(client: TestClient):
    """Chặn tấn công JWT algorithm confusion (alg: none và HS256 giả mạo)."""
    now = int(time.time())
    payload = {
        "sub": str(uuid.uuid4()),
        "session_id": str(uuid.uuid4()),
        "aud": "authenticated",
        "exp": now + 3600,
        "iat": now,
    }

    # 1. alg: none (không chữ ký)
    alg_none_token = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url(payload)}."
    r_none = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {alg_none_token}"})
    assert r_none.status_code == 401

    # 2. HS256 ký bằng secret tùy ý (server chỉ chấp nhận ES256/RS256 qua JWKS)
    hs256_token = jwt.encode(payload, "super-secret-jwt-token-with-at-least-32-characters-long", algorithm="HS256")
    r_hs256 = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {hs256_token}"})
    assert r_hs256.status_code == 401


def test_logout_revokes_jwt_immediately(client: TestClient, account: Callable[[], dict[str, str]]):
    """Đăng xuất phải thu hồi phiên ngay trong auth.sessions — JWT cũ bị từ chối tức thì."""
    headers = account()
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 200

    out = client.post(f"{API}/auth/logout", headers=headers)
    assert out.status_code == 204

    after = client.get(f"{API}/auth/me", headers=headers)
    assert after.status_code == 401


def test_banned_user_is_refused_immediately_with_valid_jwt(
    client: TestClient, credentials: Callable[[], dict],
):
    """Tài khoản bị khóa (banned_until > now) phải bị chặn ngay cả khi JWT chưa hết hạn."""
    creds = credentials()
    assert client.get(f"{API}/auth/me", headers=creds["headers"]).status_code == 200

    future = datetime.now(timezone.utc) + timedelta(days=7)
    with SessionLocal() as db:
        db.execute(
            text("UPDATE auth.users SET banned_until = :until WHERE email = :e"),
            {"until": future, "e": creds["email"]},
        )
        db.commit()

    blocked = client.get(f"{API}/auth/me", headers=creds["headers"])
    assert blocked.status_code == 401


def test_forgot_password_does_not_leak_account_existence(
    client: TestClient, credentials: Callable[[], dict],
):
    """Chống dò tìm tài khoản (Account Enumeration): email có thật và email ảo trả cùng response."""
    creds = credentials()
    existing = client.post(f"{API}/auth/forgot-password", json={"email": creds["email"]})
    unknown = client.post(
        f"{API}/auth/forgot-password",
        json={"email": f"nonexistent-{uuid.uuid4().hex[:10]}@example.com"},
    )
    assert existing.status_code == 202
    assert unknown.status_code == 202
    assert existing.json() == unknown.json()


def test_change_password_requires_reauthentication_and_revokes_session(
    client: TestClient, credentials: Callable[[], dict],
):
    """Đổi mật khẩu bắt buộc nhập đúng mật khẩu cũ và hủy phiên hiện tại sau khi đổi."""
    creds = credentials()
    new_pw = "NewPassw0rd!99"

    # Sai mật khẩu hiện tại -> 401
    wrong = client.put(
        f"{API}/auth/password",
        headers=creds["headers"],
        json={"current_password": "WrongPassword!1", "new_password": new_pw},
    )
    assert wrong.status_code == 401

    # Đúng mật khẩu hiện tại -> 204 và thu hồi phiên cũ
    ok = client.put(
        f"{API}/auth/password",
        headers=creds["headers"],
        json={"current_password": creds["password"], "new_password": new_pw},
    )
    assert ok.status_code == 204
    assert client.get(f"{API}/auth/me", headers=creds["headers"]).status_code == 401

    # Đăng nhập bằng mật khẩu cũ thất bại, mật khẩu mới thành công
    assert client.post(
        f"{API}/auth/login", json={"email": creds["email"], "password": creds["password"]}
    ).status_code == 401
    assert client.post(
        f"{API}/auth/login", json={"email": creds["email"], "password": new_pw}
    ).status_code == 200


def test_change_email_requires_reauthentication(
    client: TestClient, credentials: Callable[[], dict],
):
    """Đổi email bắt buộc xác thực lại mật khẩu hiện tại."""
    creds = credentials()
    resp = client.put(
        f"{API}/auth/email",
        headers=creds["headers"],
        json={"current_password": "WrongPassword!1", "new_email": f"pytest-{uuid.uuid4().hex[:8]}@example.com"},
    )
    assert resp.status_code == 401


def test_oauth_endpoints_reject_invalid_tokens_and_unknown_providers(client: TestClient):
    """Kiểm tra an toàn OAuth: từ chối provider lạ và bearer token giả ở /oauth/complete."""
    assert client.get(f"{API}/auth/oauth/unknown-provider/url").status_code == 404
    assert client.post(f"{API}/auth/oauth/complete").status_code == 401
    assert client.post(
        f"{API}/auth/oauth/complete",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    ).status_code == 401
