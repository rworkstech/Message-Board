"""FastAPI server for the Secure Message Board.

The server only stores and returns cipher text. It never sees the passphrase or the
plaintext, and it has no way to decrypt anything.

Users log in with key pairs made in the browser. The server stores only the public keys
and never sees a private key (see user-keys-writeup.md).
"""

import base64
import hashlib
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path as FsPath
from typing import Annotated

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Path, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from starlette.exceptions import HTTPException as StarletteHTTPException

from .keys import (
    check_encryption_key,
    check_signing_key,
    login_message,
    registration_message,
    verify_signature,
)
from .models import (
    INDEX_MAX_LEN,
    INDEX_PATTERN,
    MAX_BODY_BYTES,
    ChallengeRequest,
    ChallengeResponse,
    CreatedResponse,
    CreateMessageRequest,
    EncryptedMessage,
    MessageResponse,
    MyMessagesResponse,
    RegisterRequest,
    UserResponse,
    VerifyRequest,
)
from .store import MessageStore, StoredMessage, UserStore

load_dotenv(FsPath(__file__).resolve().parents[2] / ".env")

GENERATED_INDEX_BYTES = 16  # 128 bits -> 22 URL-safe characters, infeasible to guess

# ---- Login and session settings (see user-keys-writeup.md) ----
CHALLENGE_BYTES = 32
CHALLENGE_TTL_SECONDS = 60
MAX_OPEN_CHALLENGES = 5  # per user, so one name can't be used to fill the table
SESSION_COOKIE = "session"
SESSION_TOKEN_BYTES = 32
SESSION_TOKEN_MAX_LEN = 64  # token_urlsafe(32) is 43 characters
SESSION_IDLE_SECONDS = 30 * 60
SESSION_MAX_SECONDS = 8 * 60 * 60


@asynccontextmanager
async def lifespan(app: FastAPI):
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL is not set. Copy .env.example to .env and fill it in.")
    pool = ConnectionPool(database_url, min_size=1, max_size=10, open=True)
    app.state.store = MessageStore(pool)
    app.state.users = UserStore(pool)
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
    # The API only returns JSON, so nothing it sends should ever load or run anything.
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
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


# ---------------------------------------------------------------------------
# Users and login
# ---------------------------------------------------------------------------


def get_user_store(request: Request) -> UserStore:
    return request.app.state.users


Users = Annotated[UserStore, Depends(get_user_store)]


@app.post("/api/users", status_code=status.HTTP_201_CREATED, response_model=UserResponse)
def register(body: RegisterRequest, users: Users) -> UserResponse:
    enc_key = base64.b64decode(body.encPublicKey)
    sign_key = base64.b64decode(body.signPublicKey)
    try:
        check_encryption_key(enc_key)
        check_signing_key(sign_key)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None

    # The browser signs the registration with the new private signing key, which shows it
    # really holds the private key for the public key it is registering.
    proof_data = registration_message(body.username, _b64(enc_key), _b64(sign_key))
    if not verify_signature(sign_key, base64.b64decode(body.proof), proof_data):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "The registration proof was not signed by the signing key.",
        )

    if not users.create_user(body.username, enc_key, sign_key):
        raise HTTPException(status.HTTP_409_CONFLICT, "That username is already taken.")
    return UserResponse(username=body.username)


@app.post("/api/login/challenge", response_model=ChallengeResponse)
def login_challenge(body: ChallengeRequest, users: Users) -> ChallengeResponse:
    # Saying "no such user" leaks nothing new: registration already shows which names are taken.
    if users.get_sign_public_key(body.username) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No user with that username.")
    challenge = secrets.token_bytes(CHALLENGE_BYTES)
    if not users.create_challenge(
        body.username, challenge, CHALLENGE_TTL_SECONDS, MAX_OPEN_CHALLENGES
    ):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many login attempts. Wait a minute and try again.",
        )
    return ChallengeResponse(challenge=_b64(challenge), expiresIn=CHALLENGE_TTL_SECONDS)


@app.post("/api/login/verify", response_model=UserResponse)
def login_verify(body: VerifyRequest, users: Users, response: Response) -> UserResponse:
    failed = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Login failed. The challenge expired or the signature didn't match. Try again.",
    )
    challenge = base64.b64decode(body.challenge)

    # Deleted before the signature is checked, so a challenge can only be tried once.
    if not users.consume_challenge(body.username, challenge):
        raise failed
    sign_key = users.get_sign_public_key(body.username)
    if sign_key is None:
        raise failed
    # Rebuild the signed bytes from the server's own values, never from a string the client sent.
    data = login_message(body.username, _b64(challenge))
    if not verify_signature(sign_key, base64.b64decode(body.signature), data):
        raise failed

    token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    users.create_session(
        _hash_token(token), body.username, SESSION_IDLE_SECONDS, SESSION_MAX_SECONDS
    )
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_MAX_SECONDS,
        path="/api",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return UserResponse(username=body.username)


@app.post("/api/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, users: Users, response: Response) -> None:
    token = request.cookies.get(SESSION_COOKIE)
    if token and len(token) <= SESSION_TOKEN_MAX_LEN:
        users.delete_session(_hash_token(token))
    response.delete_cookie(
        SESSION_COOKIE, path="/api", secure=True, httponly=True, samesite="strict"
    )


def current_user(request: Request, users: Users) -> str:
    token = request.cookies.get(SESSION_COOKIE)
    username = None
    if token and len(token) <= SESSION_TOKEN_MAX_LEN:
        username = users.touch_session(_hash_token(token), SESSION_IDLE_SECONDS)
    if username is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not logged in.")
    return username


CurrentUser = Annotated[str, Depends(current_user)]


@app.get("/api/me", response_model=UserResponse)
def me(username: CurrentUser) -> UserResponse:
    return UserResponse(username=username)


@app.get("/api/me/messages", response_model=MyMessagesResponse)
def my_messages(username: CurrentUser) -> MyMessagesResponse:
    # Messages aren't linked to users yet, so nobody has any.
    return MyMessagesResponse(messages=[])


def _hash_token(token: str) -> bytes:
    # The token is 256 random bits, so a plain hash is enough (no salt or slow KDF needed).
    return hashlib.sha256(token.encode()).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")
