"""Security tests: Database-level PII masking (bodify_pii_masked role & masked.accounts view)."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from app.core.permissions import ALL_PERMISSIONS
from app.db.pii import mask_personal_data
from app.db.session import SessionLocal
from tests.conftest import API
from tests.test_admin_roles import (  # noqa: F401 - fixtures
    _remove_test_roles,
    _user_id,
    make_role,
    make_staff,
    superadmin,
)


def test_pii_is_masked_for_regular_admin_and_visible_for_superadmin(
    client: TestClient, credentials: Callable[[], dict], make_role, make_staff, superadmin: dict,
):
    """Admin thường (dù đủ 13 quyền) chỉ thấy email/tên đã che, ẩn ngày sinh & avatar; superadmin thấy đầy đủ."""
    creds = credentials()
    assert client.put(
        f"{API}/profile",
        headers=creds["headers"],
        json={"name": "Trần Bảo Mật", "date_of_birth": "1998-08-20"},
    ).status_code == 200
    uid = _user_id(creds["email"])

    staff = make_staff(make_role(*sorted(ALL_PERMISSIONS))["admin_role_id"])

    # Admin thường nhận dữ liệu đã che PII
    masked_res = client.get(f"{API}/admin/users/{uid}", headers=staff["headers"])
    assert masked_res.status_code == 200, masked_res.text
    masked = masked_res.json()
    local, domain = creds["email"].split("@")
    assert masked["email"] == f"{local[:2]}***@{domain}"
    assert masked["name"] == "Trần B***"
    assert masked["date_of_birth"] is None
    assert masked["birth_year"] == 1998
    assert masked["avatar_url"] is None
    assert masked["pii_masked"] is True

    # Chống suy diễn email bằng tìm kiếm từng phần ẩn
    hidden_substring = local[2:]
    search_res = client.get(
        f"{API}/admin/users", headers=staff["headers"], params={"search": hidden_substring}
    ).json()
    assert uid not in [u["user_id"] for u in search_res["items"]]

    # Superadmin xem được dữ liệu gốc
    raw = client.get(f"{API}/admin/users/{uid}", headers=superadmin["headers"]).json()
    assert raw["email"] == creds["email"]
    assert raw["name"] == "Trần Bảo Mật"
    assert raw["date_of_birth"] == "1998-08-20"
    assert raw["pii_masked"] is False


def test_postgres_role_bodify_pii_masked_denies_raw_pii_tables():
    """Fail-closed ở tầng PostgreSQL: role bodify_pii_masked bị từ chối đọc trực tiếp bảng chứa PII."""
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
        mask_personal_data(db)

        for forbidden_sql in (
            "SELECT email FROM auth.users LIMIT 1",
            "SELECT name, date_of_birth FROM public.user_profiles LIMIT 1",
            "SELECT content FROM public.chat_messages LIMIT 1",
            "UPDATE public.user_profiles SET role = 'superadmin' WHERE false",
        ):
            sp = db.begin_nested()
            with pytest.raises(ProgrammingError):
                db.execute(text(forbidden_sql))
            sp.rollback()
