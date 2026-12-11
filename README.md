# REST API with login and role-based access control

A FastAPI clinic-appointments service where patients, staff and admins can each reach only what they should, proven by 13 automated tests.

[![tests](https://github.com/quintoncolemantech-dev/rest-api-auth/actions/workflows/tests.yml/badge.svg)](https://github.com/quintoncolemantech-dev/rest-api-auth/actions/workflows/tests.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

![All 13 tests pass; with the admin check removed on purpose, 3 tests fail and catch it](docs/demo.gif)

*Recorded from real runs of this code.*

## The problem
APIs often ship with one endpoint someone forgot to protect. Reviewing by eye does not scale.

## What it does
| Role | Can do |
|---|---|
| patient | log in, see **only their own** appointments |
| staff | see all appointments |
| admin | everything above, plus delete user accounts |

## Security choices
- Passwords stored as salted PBKDF2-HMAC-SHA256 hashes, compared in constant time.
- Short-lived JWT access tokens (15 minutes), algorithm pinned to HS256 so `alg: none` tokens are rejected.
- Same error message for unknown user and wrong password, so usernames cannot be guessed.
- Role checks live in one `require_role()` dependency instead of being repeated in each endpoint.

## The test that guards every endpoint
`test_every_protected_route_requires_a_token` reads the app's own route list and calls every non-public endpoint without a token. A new endpoint that someone forgets to protect fails the build automatically, with no one having to remember to write a test for it.

To prove it, the admin check was removed from `DELETE /admin/users/{username}` on purpose. Three tests failed, including that one. With the check restored, all 13 pass (see the recording).

## How to run it
```bash
git clone https://github.com/quintoncolemantech-dev/rest-api-auth.git
cd rest-api-auth
pip install -r requirements.txt
pytest -v                          # 13 passed
uvicorn app.main:app --reload      # then open http://127.0.0.1:8000/docs
```
Demo logins (synthetic): `pat` / `pat-pass-123`, `nurse` / `nurse-pass-123`, `admin` / `admin-pass-123`.

## Notes
- All users and appointments are made up.
- Set `API_SECRET` in the environment for anything beyond a local demo.
