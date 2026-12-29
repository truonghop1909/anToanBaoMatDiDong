"""Security tests: IDOR / Ownership isolation, Privilege Escalation, Admin MFA (AAL2), RBAC & RLS."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import date

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.db.session import SessionLocal
from tests.conftest import API
from tests.test_admin_mfa import _enroll_and_verify, _make_admin, _totp
from tests.test_admin_roles import (  # noqa: F401 - fixtures
    _bearer,
    _remove_test_roles,
    _user_id,
    make_role,
    make_staff,
    superadmin,
)


def test_idor_owner_allowed_and_stranger_denied_with_db_integrity(
    client: TestClient,
    owner: dict[str, str],
    stranger: dict[str, str],
    plan_with_day: dict,
):
    """Cặp ca hợp lệ & vi phạm chống IDOR: owner thao tác thành công; stranger bị chặn 404 và dữ liệu DB nguyên vẹn."""
    plan_id = plan_with_day["plan"]["plan_id"]
    day_id = plan_with_day["day"]["workout_day_id"]

    # --- Ca hợp lệ: owner xem và cập nhật giáo án của chính mình ---
    assert client.get(f"{API}/workout-plans/{plan_id}", headers=owner).status_code == 200
    renamed = client.put(
        f"{API}/workout-plans/{plan_id}", headers=owner, json={"name": "Owner Updated Plan"}
    )
    assert renamed.status_code == 200 and renamed.json()["name"] == "Owner Updated Plan"

    # --- Ca vi phạm: stranger thử xem/sửa/xóa tài nguyên của owner ---
    assert client.get(f"{API}/workout-plans/{plan_id}", headers=stranger).status_code == 404
    assert client.put(
        f"{API}/workout-plans/{plan_id}", headers=stranger, json={"name": "Hacked"}
    ).status_code == 404
    assert client.delete(f"{API}/workout-plans/{plan_id}", headers=stranger).status_code == 404
    assert client.delete(f"{API}/workout-days/{day_id}", headers=stranger).status_code == 404

    # Body metrics isolation
    metric = client.post(
        f"{API}/body-metrics", headers=owner, json={"height_cm": 172, "weight_kg": 70}
    )
    assert metric.status_code in (200, 201), metric.text
    metric_id = metric.json()["metric_id"]
    assert client.delete(f"{API}/body-metrics/{metric_id}", headers=stranger).status_code == 404

    # Meal diary isolation
    meal = client.post(
        f"{API}/meals",
        headers=owner,
        json={"logged_date": str(date.today()), "name": "Bữa riêng tư"},
    )
    assert meal.status_code in (200, 201), meal.text
    meal_id = meal.json()["meal_id"]
    assert client.put(
        f"{API}/meals/{meal_id}", headers=stranger, json={"name": "Sửa trộm"}
    ).status_code == 404
    assert client.delete(f"{API}/meals/{meal_id}", headers=stranger).status_code == 404
    assert client.post(
        f"{API}/meals/{meal_id}/photo-analysis",
        headers=stranger,
        files={"file": ("meal.jpg", b"not-used", "image/jpeg")},
    ).status_code == 404

    # --- Kiểm tra trạng thái dữ liệu DB sau thao tác vi phạm: toàn bộ dữ liệu owner không bị thay đổi ---
    with SessionLocal() as db:
        plan_name = db.execute(
            text("SELECT name FROM workout_plans WHERE plan_id = :id"), {"id": plan_id}
        ).scalar_one()
        metric_exists = db.execute(
            text("SELECT count(*) FROM body_metrics WHERE metric_id = :id"), {"id": metric_id}
        ).scalar_one()
        meal_name = db.execute(
            text("SELECT name FROM meals WHERE meal_id = :id"), {"id": meal_id}
        ).scalar_one()
    assert plan_name == "Owner Updated Plan"
    assert metric_exists == 1
    assert meal_name == "Bữa riêng tư"

    # Ca hợp lệ: owner tự xóa bữa ăn và chỉ số cơ thể của chính mình -> DB xóa sạch
    assert client.delete(f"{API}/meals/{meal_id}", headers=owner).status_code == 204
    assert client.delete(f"{API}/body-metrics/{metric_id}", headers=owner).status_code == 204


def test_mass_assignment_user_cannot_escalate_role_via_profile_update(
    client: TestClient, owner: dict[str, str],
):
    """Chống leo thang đặc quyền (Mass Assignment): gửi role='superadmin' trong PUT /profile bị bỏ qua cả API lẫn DB."""
    resp = client.put(
        f"{API}/profile",
        headers=owner,
        json={"name": "Regular User", "role": "superadmin"},
    )
    assert resp.status_code == 200, resp.text
    me = client.get(f"{API}/auth/me", headers=owner).json()
    assert me["role"] == "user"
    with SessionLocal() as db:
        db_role = db.execute(
            text("SELECT role FROM user_profiles WHERE user_id = :uid"),
            {"uid": me["user"]["id"]},
        ).scalar_one()
    assert db_role == "user"


def test_admin_mfa_aal2_enforced_and_qr_is_safe_data_uri(
    client: TestClient, credentials: Callable[[], dict],
):
    """Admin bắt buộc MFA (AAL2), không thể bỏ qua bước 2 hoặc thêm/xóa factor khi chỉ có AAL1."""
    creds = credentials()

    # 1. User thường bị chặn ngay lập tức (403)
    assert client.get(f"{API}/admin/analytics/overview", headers=creds["headers"]).status_code == 403
    assert client.get(f"{API}/admin/mfa/status", headers=creds["headers"]).status_code == 403

    # 2. Nâng lên superadmin nhưng chưa cài MFA -> mfa_enroll_required
    _make_admin(creds["email"])
    r_enroll_req = client.get(f"{API}/admin/analytics/overview", headers=creds["headers"])
    assert r_enroll_req.status_code == 403
    assert r_enroll_req.json()["detail"]["code"] == "mfa_enroll_required"

    # 3. Enroll MFA -> QR trả về dạng data URI base64 an toàn (tránh XSS inline SVG)
    enrolled = client.post(f"{API}/admin/mfa/enroll", headers=creds["headers"], json={})
    assert enrolled.status_code == 201, enrolled.text
    enroll_body = enrolled.json()
    assert enroll_body["qr_code"].startswith("data:image/svg+xml;base64,")

    # 4. Verify TOTP -> nâng lên AAL2 -> được phép vào admin route
    verified = client.post(
        f"{API}/admin/mfa/verify",
        headers=creds["headers"],
        json={"factor_id": enroll_body["factor_id"], "code": _totp(enroll_body["secret"])},
    )
    assert verified.status_code == 200, verified.text
    aal2_headers = _bearer(verified.json())
    assert client.get(f"{API}/admin/analytics/overview", headers=aal2_headers).status_code == 200

    # 5. Đăng nhập mới chỉ có AAL1 -> không thể enroll thêm factor thứ 2 hoặc xóa factor cũ
    aal1_login = client.post(
        f"{API}/auth/login", json={"email": creds["email"], "password": creds["password"]}
    ).json()
    aal1_headers = _bearer(aal1_login)

    r_verify_req = client.get(f"{API}/admin/analytics/overview", headers=aal1_headers)
    assert r_verify_req.status_code == 403
    assert r_verify_req.json()["detail"]["code"] == "mfa_verify_required"

    r_second_enroll = client.post(f"{API}/admin/mfa/enroll", headers=aal1_headers, json={})
    assert r_second_enroll.status_code == 403
    assert r_second_enroll.json()["detail"]["code"] == "mfa_verify_required"

    r_remove = client.delete(
        f"{API}/admin/mfa/factors/{enroll_body['factor_id']}", headers=aal1_headers
    )
    assert r_remove.status_code == 403
    assert r_remove.json()["detail"]["code"] == "mfa_verify_required"


def test_granular_rbac_and_superadmin_only_role_management(
    client: TestClient, make_role, make_staff, superadmin: dict,
):
    """Kiểm tra phân quyền chi tiết (RBAC): chỉ được thao tác đúng quyền được cấp; chỉ superadmin quản lý roles."""
    foods_only_role = make_role("foods.view")
    food_staff = make_staff(foods_only_role["admin_role_id"])

    # Được phép xem foods
    assert client.get(f"{API}/admin/foods", headers=food_staff["headers"]).status_code == 200

    # Bị từ chối quyền chưa được cấp (users.view, analytics.view, exercises.view)
    for forbidden_path in (
        f"{API}/admin/users",
        f"{API}/admin/analytics/overview",
        f"{API}/admin/exercises",
    ):
        r = client.get(forbidden_path, headers=food_staff["headers"])
        assert r.status_code == 403
        assert r.json()["detail"]["code"] == "permission_denied"

    # Không phải superadmin -> bị chặn quản lý roles
    r_roles = client.post(
        f"{API}/admin/roles",
        headers=food_staff["headers"],
        json={"name": f"pytest-illegal-{uuid.uuid4().hex[:6]}", "permissions": ["users.ban"]},
    )
    assert r_roles.status_code == 403
    assert r_roles.json()["detail"]["code"] == "superadmin_required"


def test_rls_enabled_on_admin_rbac_tables():
    """Đảm bảo Row Level Security (RLS) được bật trên 4 bảng phân quyền quản trị."""
    expected_tables = {"permissions", "admin_roles", "admin_role_permissions", "user_admin_roles"}
    with SessionLocal() as db:
        rows = db.execute(
            text(
                "SELECT c.relname, c.relrowsecurity "
                "FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relname = ANY(:names)"
            ),
            {"names": list(expected_tables)},
        ).all()
    status_by_table = {name: enabled for name, enabled in rows}
    assert set(status_by_table) == expected_tables
    for tbl, enabled in status_by_table.items():
        assert enabled is True, f"RLS must be enabled on {tbl}"
