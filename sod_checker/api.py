import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .engine import AuditResult, audit_access
from .notes import NoteProvider, Notes, collect_notes, provider_from_env
from .uploads import UPLOAD_FIELDS, read_uploads
from .validation import (
    ROLE_PERMISSION_COLUMNS,
    USER_ROLE_COLUMNS,
    InputError,
    Rule,
    load_rules,
    parse_csv,
)

RULES_PATH = Path(__file__).resolve().parents[1] / "config" / "rules.yaml"
DASHBOARD_PATH = Path(__file__).resolve().parent / "dashboard"
SAMPLE_FILES = {
    f"{field}.csv": RULES_PATH.parents[1] / "examples" / f"{field}.csv"
    for field in UPLOAD_FIELDS
}
DEFAULT_UPLOAD_BYTES = 1024 * 1024

UPLOAD_SCHEMA = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": list(UPLOAD_FIELDS),
                    "properties": {
                        field: {"type": "string", "format": "binary"} for field in UPLOAD_FIELDS
                    },
                }
            }
        },
    }
}


@dataclass(frozen=True)
class AuditResponse(AuditResult):
    notes: Notes


def run_audit(user_roles: bytes, role_permissions: bytes, rules: tuple[Rule, ...]) -> AuditResult:
    try:
        assignments = parse_csv(user_roles, USER_ROLE_COLUMNS)
    except InputError as exc:
        raise InputError(f"user_roles: {exc}") from None
    try:
        grants = parse_csv(role_permissions, ROLE_PERMISSION_COLUMNS)
    except InputError as exc:
        raise InputError(f"role_permissions: {exc}") from None
    return audit_access(assignments, grants, rules)


def create_app(rules_path: Path = RULES_PATH, *, note_provider: NoteProvider | None = None) -> FastAPI:
    try:
        file_limit = int(os.getenv("SOD_MAX_UPLOAD_BYTES", str(DEFAULT_UPLOAD_BYTES)))
        if file_limit <= 0:
            raise ValueError
    except ValueError:
        raise ValueError("SOD_MAX_UPLOAD_BYTES must be a positive integer.") from None

    # The multipart library can include individual request bytes in its parse warnings.
    logging.getLogger("python_multipart.multipart").disabled = True

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.rules = load_rules(rules_path)
        app.state.note_provider = note_provider if note_provider is not None else provider_from_env()
        yield

    app = FastAPI(title="Segregation-of-Duties Checker", lifespan=lifespan)
    app.mount(
        "/dashboard/assets", StaticFiles(directory=DASHBOARD_PATH / "assets"),
        name="dashboard-assets",
    )

    @app.get("/", include_in_schema=False)
    async def home() -> RedirectResponse:
        return RedirectResponse("/dashboard")

    @app.get("/dashboard", include_in_schema=False)
    async def dashboard() -> FileResponse:
        return FileResponse(
            DASHBOARD_PATH / "index.html",
            media_type="text/html",
            headers={"Content-Security-Policy": "default-src 'self'; base-uri 'none'; frame-ancestors 'none'"},
        )

    @app.get("/dashboard/samples/{filename}", include_in_schema=False)
    async def sample_csv(filename: str) -> FileResponse:
        path = SAMPLE_FILES.get(filename)
        if path is None:
            raise HTTPException(404, "Sample file not found.")
        return FileResponse(path, media_type="text/csv")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post(
        "/audit",
        openapi_extra=UPLOAD_SCHEMA,
        responses={
            400: {"description": "Malformed multipart or CSV data"},
            413: {"description": "File or multipart body exceeds its byte limit"},
            415: {"description": "Expected multipart/form-data"},
        },
    )
    async def audit(
        request: Request,
        include_notes: bool = Query(False, description="Request optional Gemini advisory notes."),
    ) -> AuditResponse:
        user_roles, role_permissions = await read_uploads(request, file_limit)
        try:
            result = await run_in_threadpool(run_audit, user_roles, role_permissions, app.state.rules)
        except InputError as exc:
            raise HTTPException(400, str(exc)) from None
        notes = await collect_notes(
            include_notes, result.findings, app.state.rules, app.state.note_provider
        )
        return AuditResponse(
            result.complete, result.counts, result.findings, result.unresolved_roles, notes
        )

    return app
