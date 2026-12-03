"""FastAPI server for the Secure Message Board.

The server only stores and returns cipher text. It never sees the passphrase or the
plaintext, and it has no way to decrypt anything.

Users log in with key pairs made in the browser. The server stores only the public keys
and never sees a private key (see user-keys-writeup.md).
"""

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
from pydantic import AfterValidator
from starlette.exceptions import HTTPException as StarletteHTTPException

from .domain import (
    CHALLENGE_BYTES,
    INBOX_LIMIT,
    INDEX_MAX_LEN,
    MESSAGE_ID_HEX_LEN,
    USERNAME_MAX_LEN,
    MessageId,
    MessageIndex,
    SessionToken,
    Username,
    b64encode,
)
from .keys import direct_message_bytes, login_message, registration_message
from .models import (
    MAX_BODY_BYTES,
    ChallengeRequest,
    ChallengeResponse,
    CreatedResponse,
    CreateMessageRequest,
    DirectMessageResponse,
    EncryptedMessage,
    InboxEntryResponse,
    MessageResponse,
    MyMessagesResponse,
    RegisterRequest,
    SendDirectMessageRequest,
    SentResponse,
    UserKeysResponse,
    UserResponse,
    VerifyRequest,
)
from .store import DirectMessageStore, MessageStore, UserStore

load_dotenv(FsPath(__file__).resolve().parents[2] / ".env")

# ---- Login and session settings (see user-keys-writeup.md) ----
CHALLENGE_TTL_SECONDS = 60
MAX_OPEN_CHALLENGES = 5  # per user, so one name can't be used to fill the table
SESSION_COOKIE = "session"
# Shared by set_cookie and delete_cookie: a browser only deletes a cookie whose attributes
# match the ones it was set with.
SESSION_COOKIE_ATTRS = dict(path="/api", secure=True, httponly=True, samesite="strict")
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
    app.state.direct_messages = DirectMessageStore(pool)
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
# The {index} in the URL becomes a MessageIndex, which checks the rule; a bad one is a 422.
# (FastAPI only allows simple types for path parameters, so this is declared as str.)
IndexParam = Annotated[str, Path(max_length=INDEX_MAX_LEN), AfterValidator(MessageIndex)]


@app.post("/api/messages", status_code=status.HTTP_201_CREATED, response_model=CreatedResponse)
def create_message(body: CreateMessageRequest, store: Store) -> CreatedResponse:
    stored = body.message.to_stored()

    if body.index is not None:
        if not store.insert(body.index, stored):
            raise HTTPException(status.HTTP_409_CONFLICT, "That index is already taken.")
        return CreatedResponse(index=body.index)

    # System-generated index. A collision at 128 bits is practically impossible,
    # but retry anyway rather than overwrite or fail.
    for _ in range(3):
        index = MessageIndex.generate()
        if store.insert(index, stored):
            return CreatedResponse(index=index)
    raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Could not generate an index.")


@app.get("/api/messages/{index}", response_model=MessageResponse)
def get_message(index: IndexParam, store: Store) -> MessageResponse:
    stored = store.get(index)
    if stored is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No message with that index.")
    return MessageResponse(index=index, message=EncryptedMessage.from_stored(stored))


# ---------------------------------------------------------------------------
# Users and login
# ---------------------------------------------------------------------------


def get_user_store(request: Request) -> UserStore:
    return request.app.state.users


Users = Annotated[UserStore, Depends(get_user_store)]


@app.post("/api/users", status_code=status.HTTP_201_CREATED, response_model=UserResponse)
def register(body: RegisterRequest, users: Users) -> UserResponse:
    # By now the keys are EncryptionPublicKey / SigningPublicKey objects, so their type, size,
    # curve, and exponent have already been checked (domain.py).
    #
    # The browser signs the registration with the new private signing key, which shows it
    # really holds the private key for the public key it is registering.
    proof_data = registration_message(body.username, body.encPublicKey, body.signPublicKey)
    if not body.signPublicKey.verify(body.proof, proof_data):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "The registration proof was not signed by the signing key.",
        )

    if not users.create_user(body.username, body.encPublicKey, body.signPublicKey):
        raise HTTPException(status.HTTP_409_CONFLICT, "That username is already taken.")
    return UserResponse(username=body.username)


@app.post("/api/login/challenge", response_model=ChallengeResponse)
def login_challenge(body: ChallengeRequest, users: Users) -> ChallengeResponse:
    # Saying "no such user" leaks nothing new: registration already shows which names are taken.
    if not users.user_exists(body.username):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No user with that username.")
    challenge = secrets.token_bytes(CHALLENGE_BYTES)
    if not users.create_challenge(
        body.username, challenge, CHALLENGE_TTL_SECONDS, MAX_OPEN_CHALLENGES
    ):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many login attempts. Wait a minute and try again.",
        )
    return ChallengeResponse(challenge=b64encode(challenge), expiresIn=CHALLENGE_TTL_SECONDS)


@app.post("/api/login/verify", response_model=UserResponse)
def login_verify(body: VerifyRequest, users: Users, response: Response) -> UserResponse:
    failed = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Login failed. The challenge expired or the signature didn't match. Try again.",
    )
    # Deleted before the signature is checked, so a challenge can only be tried once.
    if not users.consume_challenge(body.username, body.challenge):
        raise failed
    sign_key = users.get_sign_public_key(body.username)
    if sign_key is None:
        raise failed
    # Rebuild the signed bytes from the server's own values, never from a string the client sent.
    data = login_message(body.username, body.challenge)
    if not sign_key.verify(body.signature, data):
        raise failed

    token = SessionToken.generate()
    users.create_session(token, body.username, SESSION_IDLE_SECONDS, SESSION_MAX_SECONDS)
    response.set_cookie(
        SESSION_COOKIE, token.value, max_age=SESSION_MAX_SECONDS, **SESSION_COOKIE_ATTRS
    )
    return UserResponse(username=body.username)


@app.post("/api/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, users: Users, response: Response) -> None:
    token = SessionToken.from_cookie(request.cookies.get(SESSION_COOKIE))
    if token is not None:
        users.delete_session(token)
    response.delete_cookie(SESSION_COOKIE, **SESSION_COOKIE_ATTRS)


def current_user(request: Request, users: Users) -> Username:
    """The logged-in user, from the session cookie.

    This is the only place a request's identity comes from. The sender of a direct message
    comes from here, never from a field in the request body.
    """
    token = SessionToken.from_cookie(request.cookies.get(SESSION_COOKIE))
    username = None if token is None else users.touch_session(token, SESSION_IDLE_SECONDS)
    if username is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not logged in.")
    return username


CurrentUser = Annotated[Username, Depends(current_user)]


@app.get("/api/me", response_model=UserResponse)
def me(username: CurrentUser) -> UserResponse:
    return UserResponse(username=username)


# ---------------------------------------------------------------------------
# Direct messages (end-to-end encrypted, user to user)
# ---------------------------------------------------------------------------
#
# The browser does all the cryptography. The server checks the shape of what it is given,
# checks the sender's signature with the sender's stored key, and stores the cipher text.


def get_direct_message_store(request: Request) -> DirectMessageStore:
    return request.app.state.direct_messages


DirectMessages = Annotated[DirectMessageStore, Depends(get_direct_message_store)]
# Path parameters are parsed into domain primitives; a bad one is a 422.
UsernameParam = Annotated[
    str, Path(max_length=USERNAME_MAX_LEN), AfterValidator(Username.from_input)
]
MessageIdParam = Annotated[str, Path(max_length=MESSAGE_ID_HEX_LEN), AfterValidator(MessageId)]


@app.get("/api/users/{username}/keys", response_model=UserKeysResponse)
def user_keys(username: UsernameParam, _: CurrentUser, users: Users) -> UserKeysResponse:
    """A user's public keys. Only logged-in users can look them up, one name at a time, and
    there is no endpoint that lists every user."""
    keys = users.get_public_keys(username)
    if keys is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No user with that username.")
    return UserKeysResponse.from_keys(keys)


@app.post(
    "/api/direct-messages", status_code=status.HTTP_201_CREATED, response_model=SentResponse
)
def send_direct_message(
    body: SendDirectMessageRequest, sender: CurrentUser, users: Users, store: DirectMessages
) -> SentResponse:
    if users.get_public_keys(body.recipient) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No user with that username.")

    # The sender is the logged-in user. The request has no sender field at all.
    msg = body.to_message(sender)

    # The signature must be by the logged-in user's own signing key, over bytes rebuilt from
    # the server's values (including that sender). A message signed by anyone else, or
    # addressed to someone else, is refused here as well as by the recipient's browser.
    sign_key = users.get_sign_public_key(sender)
    if sign_key is None or not sign_key.verify(msg.signature, direct_message_bytes(msg)):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "The message signature doesn't match your signing key.",
        )

    if not store.insert(msg):
        raise HTTPException(status.HTTP_409_CONFLICT, "A message with that id already exists.")
    return SentResponse(id=msg.id)


@app.get("/api/me/messages", response_model=MyMessagesResponse)
def my_messages(username: CurrentUser, store: DirectMessages) -> MyMessagesResponse:
    """Messages sent to the logged-in user: id, sender, and time. Newest first."""
    entries = store.inbox(username, INBOX_LIMIT)
    return MyMessagesResponse(messages=[InboxEntryResponse.from_entry(e) for e in entries])


@app.get("/api/me/messages/{msg_id}", response_model=DirectMessageResponse)
def my_message(
    msg_id: MessageIdParam, username: CurrentUser, store: DirectMessages
) -> DirectMessageResponse:
    # The query only matches messages sent to this user. One sent to someone else gets the
    # same 404 as one that doesn't exist, so this can't be used to probe for message ids.
    received = store.get_for_recipient(username, msg_id)
    if received is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such message.")
    return DirectMessageResponse.from_received(received)
