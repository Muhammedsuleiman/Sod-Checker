from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sod_checker.api import create_app

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("SOD_MAX_UPLOAD_BYTES", raising=False)
    with TestClient(create_app()) as client:
        yield client


def test_dashboard_serves_same_origin_assets(client):
    home = client.get("/", follow_redirects=False)
    assert home.status_code == 307
    assert home.headers["location"] == "/dashboard"

    page = client.get("/dashboard")
    assert page.status_code == 200
    assert "default-src 'self'" in page.headers["content-security-policy"]
    assert 'id="run-audit" type="submit" disabled' in page.text
    for path in ("/dashboard/assets/dashboard.css", "/dashboard/assets/dashboard.js"):
        assert path in page.text
        assert client.get(path).status_code == 200


def test_dashboard_samples_can_be_uploaded_to_audit(client):
    files = {}
    for field in ("user_roles", "role_permissions"):
        filename = f"{field}.csv"
        response = client.get(f"/dashboard/samples/{filename}")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")
        assert response.content == (EXAMPLES / filename).read_bytes()
        files[field] = (filename, response.content, "text/csv")

    response = client.post("/audit?include_notes=false", files=files)
    assert response.status_code == 200
    audit = response.json()
    assert audit["complete"] is False
    assert [(finding["user_id"], finding["rule_id"]) for finding in audit["findings"]] == [
        ("U001", "SOD-PAY-001"),
    ]
    assert audit["findings"][0]["granting_roles"] == {
        "payments.create": ["PAYMENT_CLERK"],
        "payments.approve": ["PAYMENT_APPROVER"],
    }
    assert audit["unresolved_roles"] == [{"user_id": "U003", "role_id": "UNKNOWN_ROLE"}]
    assert audit["notes"]["status"] == "disabled"


@pytest.mark.parametrize("path", ["rules.yaml", "other.csv", "%2e%2e%2fconfig%2frules.yaml"])
def test_only_the_sample_fixtures_are_exposed(client, path):
    assert client.get(f"/dashboard/samples/{path}").status_code == 404
