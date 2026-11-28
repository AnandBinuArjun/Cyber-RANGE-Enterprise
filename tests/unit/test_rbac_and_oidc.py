"""Unit & API contract tests for OIDC authentication and lab-scoped RBAC roles."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Callable

from cyberrange_api.models import Lab, User


def test_unauthenticated_and_expired_token_return_401_problem_json(
    api_client: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]

    # Missing header -> 401 application/problem+json
    r1 = api_client.get(f"/api/v1/labs/{lab_a.id}/assets")
    assert r1.status_code == 401
    assert r1.headers["content-type"].startswith("application/problem+json")
    assert "correlation_id" in r1.json()

    # Expired token -> 401
    expired_token = make_oidc_token(
        subject=users["viewer"].oidc_subject,
        expires_delta=timedelta(minutes=-5),
    )
    r2 = api_client.get(
        f"/api/v1/labs/{lab_a.id}/assets",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert r2.status_code == 401

    # Wrong audience -> 401
    bad_aud_token = make_oidc_token(
        subject=users["viewer"].oidc_subject,
        audience="wrong-audience",
    )
    r3 = api_client.get(
        f"/api/v1/labs/{lab_a.id}/assets",
        headers={"Authorization": f"Bearer {bad_aud_token}"},
    )
    assert r3.status_code == 401


def test_role_matrix_enforcement_across_endpoints(
    api_client: Any,
    seeded_labs: dict[str, object],
    make_oidc_token: Callable[..., str],
) -> None:
    lab_a: Lab = seeded_labs["lab_a"]  # type: ignore[assignment]
    users: dict[str, User] = seeded_labs["users"]  # type: ignore[assignment]

    viewer_tok = make_oidc_token(users["viewer"].oidc_subject)
    analyst_tok = make_oidc_token(users["analyst"].oidc_subject)
    auditor_tok = make_oidc_token(users["auditor"].oidc_subject)

    # Viewer can read assets, alerts, rules, connectors, controls
    for path in ["assets", "alerts", "rules", "connectors", "controls"]:
        res = api_client.get(
            f"/api/v1/labs/{lab_a.id}/{path}",
            headers={"Authorization": f"Bearer {viewer_tok}"},
        )
        assert res.status_code == 200, f"Viewer failed on GET /{path}"

    # Viewer cannot create a case (403)
    res_case_viewer = api_client.post(
        f"/api/v1/labs/{lab_a.id}/cases",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={"title": "FIXTURE Unauthorized Case", "severity": "high", "alert_ids": []},
    )
    assert res_case_viewer.status_code == 403

    # Analyst can create a case (201)
    res_case_analyst = api_client.post(
        f"/api/v1/labs/{lab_a.id}/cases",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"title": "FIXTURE Authorized Analyst Case", "severity": "high", "alert_ids": []},
    )
    assert res_case_analyst.status_code == 201
    created_case = res_case_analyst.json()
    assert created_case["version"] == 1

    # Analyst cannot read /audit (403); Auditor can read /audit (200)
    res_audit_analyst = api_client.get(
        f"/api/v1/labs/{lab_a.id}/audit",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert res_audit_analyst.status_code == 403

    res_audit_auditor = api_client.get(
        f"/api/v1/labs/{lab_a.id}/audit",
        headers={"Authorization": f"Bearer {auditor_tok}"},
    )
    assert res_audit_auditor.status_code == 200
    assert res_audit_auditor.json()["total_returned"] >= 1
