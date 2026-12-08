import asyncio
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sod_checker.api import create_app
from sod_checker.validation import RuleConfigError

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def sample_files():
    return {
        field: (f"{field}.csv", (ROOT / "examples" / f"{field}.csv").read_bytes(), "text/csv")
        for field in ("user_roles", "role_permissions")
    }


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("SOD_MAX_UPLOAD_BYTES", raising=False)
    with TestClient(create_app()) as client:
        yield client


def test_health_and_swagger_schema(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/docs").status_code == 200
    operation = client.get("/openapi.json").json()["paths"]["/audit"]["post"]
    schema = operation["requestBody"]["content"]["multipart/form-data"]["schema"]
    assert schema["properties"] == {
        "user_roles": {"type": "string", "format": "binary"},
        "role_permissions": {"type": "string", "format": "binary"},
    }


def test_sample_audit(client, sample_files):
    response = client.post("/audit", files=sample_files)
    assert response.status_code == 200
    result = response.json()
    assert result["notes"] == {"status": "disabled", "by_rule": []}
    assert result["complete"] is False
    assert result["counts"] == {
        "users": 3, "assignments": 4, "grants": 2, "findings": 1, "unresolved_assignments": 1,
    }
    assert result["unresolved_roles"] == [{"user_id": "U003", "role_id": "UNKNOWN_ROLE"}]
    assert result["findings"] == [
        {
            "user_id": "U001",
            "rule_id": "SOD-PAY-001",
            "title": "Create and approve payments",
            "severity": "high",
            "permissions": ["payments.create", "payments.approve"],
            "granting_roles": {
                "payments.create": ["PAYMENT_CLERK"],
                "payments.approve": ["PAYMENT_APPROVER"],
            },
        }
    ]


def test_complete_audit_without_conflicts(client, sample_files):
    sample_files["user_roles"] = ("roles.csv", b"user_id,role_id\nU2,PAYMENT_CLERK")
    response = client.post("/audit", files=sample_files)
    assert response.status_code == 200
    assert response.json()["complete"] is True
    assert response.json()["findings"] == response.json()["unresolved_roles"] == []


@pytest.mark.parametrize(
    ("field", "data", "message"),
    [
        ("user_roles", b"user_id,role_id\nsecret,", "row 2, role_id"),
        ("role_permissions", b"role_id,permission_id\nsecret,\xff", "UTF-8"),
    ],
)
def test_invalid_csv_response_omits_raw_cells_and_filename(client, sample_files, field, data, message):
    sample_files[field] = ("secret-name.csv", data)
    response = client.post("/audit", files=sample_files)
    assert response.status_code == 400
    assert field in response.json()["detail"]
    assert message in response.json()["detail"]
    assert "secret" not in response.text


def test_requires_exactly_two_named_files(client, sample_files):
    response = client.post("/audit", files={"user_roles": sample_files["user_roles"]})
    assert response.status_code == 400
    duplicate = [("user_roles", sample_files["user_roles"])] * 2
    assert client.post("/audit", files=duplicate).status_code == 400
    assert client.post("/audit", json={}).status_code == 415


@pytest.mark.parametrize("data", [b"not a multipart body", b"--demo\r\n"])
def test_malformed_multipart(client, data, caplog):
    response = client.post(
        "/audit", headers={"content-type": "multipart/form-data; boundary=demo"}, content=data
    )
    assert response.status_code == 400
    assert "multipart" in response.json()["detail"].lower()
    assert not any(record.name == "python_multipart.multipart" for record in caplog.records)


def test_per_file_limit_allows_exact_size_and_rejects_one_more_byte(monkeypatch, sample_files):
    limit = max(len(data) for _, data, _ in sample_files.values())
    monkeypatch.setenv("SOD_MAX_UPLOAD_BYTES", str(limit))
    with TestClient(create_app()) as client:
        assert client.post("/audit", files=sample_files).status_code == 200
        field = max(sample_files, key=lambda key: len(sample_files[key][1]))
        name, data, content_type = sample_files[field]
        sample_files[field] = (name, data + b" ", content_type)
        response = client.post("/audit", files=sample_files)
    assert response.status_code == 413
    assert response.json()["detail"] == f"Each CSV must be at most {limit} bytes."


def test_body_limit_rejects_stream_without_content_length(monkeypatch):
    monkeypatch.setenv("SOD_MAX_UPLOAD_BYTES", "32")
    app = create_app()
    sent_chunks = 0

    async def chunks():
        nonlocal sent_chunks
        yield (
            b'--demo\r\nContent-Disposition: form-data; name="user_roles"; filename="x"\r\n\r\n'
            b'user_id,role_id\r\n--demo--\r\n'
        )
        for _ in range(32):
            sent_chunks += 1
            yield b"x" * 2048

    async def post():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            return await client.post(
                "/audit", headers={"content-type": "multipart/form-data; boundary=demo"},
                content=chunks(),
            )

    with TestClient(app):
        response = asyncio.run(post())
    assert response.status_code == 413
    assert "Multipart body" in response.json()["detail"]
    assert sent_chunks < 32


def test_rules_must_be_valid_at_startup(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: []", encoding="utf-8")
    with pytest.raises(RuleConfigError, match="nonempty"):
        with TestClient(create_app(rules)):
            pytest.fail("The server started with an empty rule list.")
