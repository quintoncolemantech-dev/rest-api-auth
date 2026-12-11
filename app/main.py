"""Clinic appointments API with login and role-based access control.

All users and records are synthetic. Roles:
  - patient: can read only their own appointments
  - staff:   can read every appointment
  - admin:   can also delete user accounts
"""
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

SECRET = os.environ.get("API_SECRET", "dev-only-secret-change-me-32-bytes!!")
TOKEN_MINUTES = 15
ITERATIONS = 200_000

app = FastAPI(title="Clinic Appointments API (demo)")
bearer = HTTPBearer(auto_error=False)


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def _user(uid: int, name: str, role: str, password: str) -> dict:
    salt = os.urandom(16)
    return {"id": uid, "username": name, "role": role, "salt": salt, "hash": _hash(password, salt)}


USERS = {
    "pat": _user(1, "pat", "patient", "pat-pass-123"),
    "sam": _user(2, "sam", "patient", "sam-pass-123"),
    "nurse": _user(3, "nurse", "staff", "nurse-pass-123"),
    "admin": _user(4, "admin", "admin", "admin-pass-123"),
}
APPOINTMENTS = [
    {"id": 101, "patient_id": 1, "when": "2026-12-14T09:00", "clinic": "Primary care"},
    {"id": 102, "patient_id": 2, "when": "2026-12-15T13:30", "clinic": "Physical therapy"},
    {"id": 103, "patient_id": 1, "when": "2026-12-20T10:15", "clinic": "Audiology"},
]


class Login(BaseModel):
    username: str
    password: str


def make_token(user: dict, minutes: int = TOKEN_MINUTES) -> str:
    now = datetime.now(timezone.utc)
    claims = {"sub": user["username"], "role": user["role"], "iat": now, "exp": now + timedelta(minutes=minutes)}
    return jwt.encode(claims, SECRET, algorithm="HS256")


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing token", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = jwt.decode(creds.credentials, SECRET, algorithms=["HS256"])  # pin the algorithm
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    user = USERS.get(claims.get("sub"))
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown user")
    return user


def require_role(*roles: str):
    def check(user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Not allowed for your role")
        return user
    return check


@app.post("/login")
def login(body: Login) -> dict:
    user = USERS.get(body.username)
    # Same error for unknown user and wrong password, so attackers cannot list usernames.
    if user is None or not hmac.compare_digest(_hash(body.password, user["salt"]), user["hash"]):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong username or password")
    return {"access_token": make_token(user), "token_type": "bearer"}


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/me")
def me(user: dict = Depends(current_user)) -> dict:
    return {"username": user["username"], "role": user["role"]}


@app.get("/appointments")
def appointments(user: dict = Depends(current_user)) -> list[dict]:
    if user["role"] == "patient":
        return [a for a in APPOINTMENTS if a["patient_id"] == user["id"]]
    return APPOINTMENTS


@app.delete("/admin/users/{username}", status_code=204)
def delete_user(username: str, _: dict = Depends(require_role("admin"))) -> None:
    if username not in USERS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such user")
    del USERS[username]
