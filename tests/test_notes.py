import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sod_checker.api import create_app
from sod_checker.notes import GeminiProvider, MAX_PROVIDER_RESPONSE_BYTES, NoteContext, NoteProvider

ROOT = Path(__file__).resolve().parents[1]
CONTEXT = NoteContext("SOD-PAY-001", "high", ("payments.create", "payments.approve"))
NOTE = "Combining payment creation and approval bypasses independent review. Verify business need with the access owner."
FILES = {
    "user_roles": (
        "private-assignments.csv",
        b"user_id,role_id\nUSER-1,ROLE-1\nUSER-2,ROLE-1\nUSER-2,UNKNOWN-ROLE",
    ),
    "role_permissions": (
        "private-grants.csv",
        b"role_id,permission_id\nROLE-1,payments.create\nROLE-1,payments.approve",
    ),
}


def audit(client, include_notes=False, files=FILES):
    response = client.post(
        "/audit", params={"include_notes": str(include_notes).lower()}, files=files
    )
    assert response.status_code == 200
    body = response.json()
    notes = body.pop("notes")
    return body, notes


def test_notes_are_opt_in_and_one_call_serves_both_findings():
    provider = AsyncMock(spec=NoteProvider)
    provider.generate.return_value = NOTE
    with TestClient(create_app(note_provider=provider)) as client:
        baseline, notes = audit(client)
        assert notes == {"status": "disabled", "by_rule": []}
        provider.generate.assert_not_called()
        with_notes, notes = audit(client, include_notes=True)

    provider.generate.assert_awaited_once_with(CONTEXT)
    assert with_notes == baseline
    assert len(with_notes["findings"]) == 2
    assert not with_notes["complete"]
    assert notes == {
        "status": "available",
        "by_rule": [{"rule_id": CONTEXT.rule_id, "status": "available", "text": NOTE}],
    }


def test_missing_configuration_returns_unconfigured(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    with TestClient(create_app()) as client:
        baseline, _ = audit(client)
        result, notes = audit(client, include_notes=True)
    assert result == baseline
    assert notes == {"status": "unconfigured", "by_rule": []}


def test_no_findings_skip_provider():
    provider = AsyncMock(spec=NoteProvider)
    files = FILES | {"user_roles": ("users.csv", b"user_id,role_id\nUSER-1,UNKNOWN-ROLE")}
    with TestClient(create_app(note_provider=provider)) as client:
        result, notes = audit(client, include_notes=True, files=files)
    provider.generate.assert_not_called()
    assert result["findings"] == []
    assert notes == {"status": "not_applicable", "by_rule": []}


@pytest.mark.parametrize("provider_error", [RuntimeError("private provider details"), TimeoutError()])
def test_provider_failure_preserves_audit(provider_error):
    provider = AsyncMock(spec=NoteProvider)
    provider.generate.side_effect = provider_error
    with TestClient(create_app(note_provider=provider)) as client:
        baseline, _ = audit(client)
        result, notes = audit(client, include_notes=True)
    assert result == baseline
    assert notes == {
        "status": "unavailable",
        "by_rule": [{"rule_id": CONTEXT.rule_id, "status": "unavailable", "text": None}],
    }


def test_slow_provider_is_cancelled(monkeypatch):
    monkeypatch.setattr("sod_checker.notes.NOTE_TIMEOUT_SECONDS", 0.01)
    provider = AsyncMock(spec=NoteProvider)
    cancelled = False

    async def slow_call(context):
        nonlocal cancelled
        try:
            await asyncio.sleep(10)
        finally:
            cancelled = True

    provider.generate.side_effect = slow_call
    with TestClient(create_app(note_provider=provider)) as client:
        _, notes = audit(client, include_notes=True)
    assert cancelled
    assert notes["status"] == "unavailable"


def test_notes_cap_distinct_rule_requests_and_report_partial_results(tmp_path):
    path = tmp_path / "rules.yaml"
    entry = (ROOT / "config/rules.yaml").read_text(encoding="utf-8").split("\n", 1)[1].rstrip()
    rules = [entry.replace("SOD-PAY-001", f"SOD-PAY-{n:03}") for n in range(1, 5)]
    path.write_text("rules:\n" + "\n".join(rules), encoding="utf-8")
    provider = AsyncMock(spec=NoteProvider)
    provider.generate.side_effect = [NOTE, "", NOTE]
    with TestClient(create_app(path, note_provider=provider)) as client:
        result, notes = audit(client, include_notes=True)

    assert provider.generate.await_count == 3
    assert len(result["findings"]) == 8
    assert notes["status"] == "partial"
    assert [entry["status"] for entry in notes["by_rule"]] == [
        "available", "unavailable", "available", "limit_reached",
    ]


def test_gemini_transport_sends_only_canonical_rule_data():
    def handle(request):
        assert request.method == "POST"
        assert request.url.host == "generativelanguage.googleapis.com"
        assert request.url.path == "/v1beta/models/gemini-example:generateContent"
        assert request.headers["x-goog-api-key"] == "mock-key"
        assert not request.url.query
        payload = json.loads(request.content)
        assert json.loads(payload["contents"][0]["parts"][0]["text"]) == {
            "rule_id": CONTEXT.rule_id,
            "severity": CONTEXT.severity,
            "permissions": list(CONTEXT.permissions),
        }
        for private in (b"USER-1", b"ROLE-1", b"private-assignments.csv", b"Create and approve payments"):
            assert private not in request.content
        assert payload["generationConfig"] == {"maxOutputTokens": 256}
        body = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": NOTE}]}}]}
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps(body).encode()))

    provider = GeminiProvider("mock-key", "gemini-example", transport=httpx.MockTransport(handle))
    with TestClient(create_app(note_provider=provider)) as client:
        _, notes = audit(client, include_notes=True)
    assert notes["by_rule"][0]["text"] == NOTE


@pytest.mark.parametrize(
    ("status", "body"),
    [(503, b"private details"), (200, b"{}"), (200, b"x" * (MAX_PROVIDER_RESPONSE_BYTES + 1))],
)
def test_gemini_transport_rejects_unusable_responses(status, body):
    def handle(request):
        return httpx.Response(status, stream=httpx.ByteStream(body))

    provider = GeminiProvider("mock-key", "gemini-example", transport=httpx.MockTransport(handle))
    with TestClient(create_app(note_provider=provider)) as client:
        _, notes = audit(client, include_notes=True)
    assert notes["status"] == "unavailable"
    assert notes["by_rule"][0]["text"] is None
