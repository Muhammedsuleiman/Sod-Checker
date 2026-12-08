from collections.abc import AsyncIterator

from fastapi import HTTPException, Request
from python_multipart.multipart import parse_options_header
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect

UPLOAD_FIELDS = ("user_roles", "role_permissions")
MULTIPART_OVERHEAD_BYTES = 16 * 1024


class UploadTooLarge(MultiPartException):
    pass


class AuditMultipartParser(MultiPartParser):
    def __init__(self, request: Request, file_limit: int):
        self.file_limit = file_limit
        self.part_bytes = 0
        self.finished = False
        super().__init__(
            request.headers, self.bounded_stream(request), max_files=len(UPLOAD_FIELDS), max_fields=0
        )

    async def bounded_stream(self, request: Request) -> AsyncIterator[bytes]:
        body_limit = len(UPLOAD_FIELDS) * self.file_limit + MULTIPART_OVERHEAD_BYTES
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                length = int(content_length)
            except ValueError:
                raise MultiPartException("Invalid Content-Length.") from None
            if length < 0:
                raise MultiPartException("Invalid Content-Length.")
            if length > body_limit:
                raise UploadTooLarge(f"Multipart body exceeds {body_limit} bytes.")

        received = 0
        async for chunk in request.stream():
            received += len(chunk)
            if received > body_limit:
                raise UploadTooLarge(f"Multipart body exceeds {body_limit} bytes.")
            yield chunk

    def on_part_begin(self) -> None:
        self.part_bytes = 0
        super().on_part_begin()

    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        self.part_bytes += end - start
        if self.part_bytes > self.file_limit:
            raise UploadTooLarge(f"Each CSV must be at most {self.file_limit} bytes.")
        super().on_part_data(data, start, end)

    def on_end(self) -> None:
        self.finished = True


async def read_uploads(request: Request, file_limit: int) -> tuple[bytes, bytes]:
    media_type, _ = parse_options_header(request.headers.get("content-type"))
    if media_type.lower() != b"multipart/form-data":
        raise HTTPException(415, "Expected multipart/form-data with two CSV files.")

    parser = AuditMultipartParser(request, file_limit)
    try:
        form = await parser.parse()
    except UploadTooLarge as exc:
        raise HTTPException(413, exc.message) from None
    except (MultiPartException, ClientDisconnect):
        raise HTTPException(400, "Malformed multipart upload. Send exactly two CSV files.") from None

    try:
        if not parser.finished:
            raise HTTPException(400, "Multipart upload ended before its closing boundary.")
        user_roles, role_permissions = (form.get(name) for name in UPLOAD_FIELDS)
        if (
            len(form.multi_items()) != len(UPLOAD_FIELDS)
            or not isinstance(user_roles, UploadFile)
            or not isinstance(role_permissions, UploadFile)
        ):
            raise HTTPException(400, "Send one file each in user_roles and role_permissions.")
        return await user_roles.read(), await role_permissions.read()
    finally:
        await form.close()
