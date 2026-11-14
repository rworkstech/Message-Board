"""FastAPI server for the Secure Message Board.

The server only stores and returns cipher text. It never sees the passphrase or the
plaintext, and it has no way to decrypt anything.
"""

import base64
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path as FsPath
from typing import Annotated

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Path, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from starlette.exceptions import HTTPException as StarletteHTTPException

from .models import (
    INDEX_MAX_LEN,
    INDEX_PATTERN,
    MAX_BODY_BYTES,
    CreatedResponse,
    CreateMessageRequest,
    EncryptedMessage,
    MessageResponse,
)
from .store import MessageStore, StoredMessage

load_dotenv(FsPath(__file__).resolve().parents[2] / ".env")

GENERATED_INDEX_BYTES = 16  # 128 bits -> 22 URL-safe characters, infeasible to guess


@asynccontextmanager
async def lifespan(app: FastAPI):
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL is not set. Copy .env.example to .env and fill it in.")
    pool = ConnectionPool(database_url, min_size=1, max_size=10, open=True)
    app.state.store = MessageStore(pool)
    try:
        yield
    finally:
        pool.close()


app = FastAPI(title="Secure Message Board API", lifespan=lifespan)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------


class BodySizeLimitMiddleware:
    """Rejects request bodies larger than max_bytes with 413, including chunked uploads
    that don't send a Content-Length header."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        for name, value in scope["headers"]:
            if name == b"content-length":
                try:
                    too_big = int(value) > self.max_bytes
                except ValueError:
                    too_big = True
                if too_big:
                    response = JSONResponse({"detail": "Request body too large."}, status_code=413)
                    return await response(scope, receive, send)

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise StarletteHTTPException(status_code=413, detail="Request body too large.")
            return message

        await self.app(scope, limited_receive, send)


app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    # FastAPI's default 422 echoes the submitted values back. Return only where and why.
    errors = [{"loc": e.get("loc"), "msg": e.get("msg")} for e in exc.errors()]
    return JSONResponse({"detail": jsonable_encoder(errors)}, status_code=422)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def get_store(request: Request) -> MessageStore:
    return request.app.state.store


Store = Annotated[MessageStore, Depends(get_store)]
IndexParam = Annotated[str, Path(pattern=INDEX_PATTERN, max_length=INDEX_MAX_LEN)]


@app.post("/api/messages", status_code=status.HTTP_201_CREATED, response_model=CreatedResponse)
def create_message(body: CreateMessageRequest, store: Store) -> CreatedResponse:
    m = body.message
    stored = StoredMessage(
        version=m.v,
        kdf=m.kdf,
        iterations=m.iter,
        salt=m.salt_bytes(),
        iv=m.iv_bytes(),
        ciphertext=m.ct_bytes(),
    )

    if body.index is not None:
        if not store.insert(body.index, stored):
            raise HTTPException(status.HTTP_409_CONFLICT, "That index is already taken.")
        return CreatedResponse(index=body.index)

    # System-generated index. A collision at 128 bits is practically impossible,
    # but retry anyway rather than overwrite or fail.
    for _ in range(3):
        index = secrets.token_urlsafe(GENERATED_INDEX_BYTES)
        if store.insert(index, stored):
            return CreatedResponse(index=index)
    raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Could not generate an index.")


@app.get("/api/messages/{index}", response_model=MessageResponse)
def get_message(index: IndexParam, store: Store) -> MessageResponse:
    stored = store.get(index)
    if stored is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No message with that index.")
    return MessageResponse(
        index=index,
        message=EncryptedMessage.model_construct(
            v=stored.version,
            kdf=stored.kdf,
            iter=stored.iterations,
            salt=_b64(stored.salt),
            iv=_b64(stored.iv),
            ct=_b64(stored.ciphertext),
        ),
    )


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")
