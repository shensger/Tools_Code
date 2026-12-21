"""Path of Exile OAuth (public client, authorization code + PKCE) for character access.

Setup (once, by the user): register an app at
  https://www.pathofexile.com/my-account/applications
as a public client with redirect URI http://127.0.0.1:8080/callback, then set
POE_OAUTH_CLIENT_ID to its client id. No client secret is used.

Tokens are stored per user in ~/.poe2-mcp/token.json (outside the repo). Access tokens
for public clients last about 10 hours. The refresh token (about 7 days) renews them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

AUTHORIZE_URL = "https://www.pathofexile.com/oauth/authorize"
TOKEN_URL = "https://www.pathofexile.com/oauth/token"
REDIRECT_HOST = "127.0.0.1"
REDIRECT_PORT = 8080
REDIRECT_PATH = "/callback"
REDIRECT_URI = f"http://{REDIRECT_HOST}:{REDIRECT_PORT}{REDIRECT_PATH}"
SCOPES = "account:characters account:profile"
TOKEN_FILE = Path(os.environ.get("POE2_MCP_HOME", Path.home() / ".poe2-mcp")) / "token.json"


class AuthError(RuntimeError):
    pass


def client_id() -> str:
    cid = os.environ.get("POE_OAUTH_CLIENT_ID", "").strip()
    if not cid:
        raise AuthError(
            "POE_OAUTH_CLIENT_ID is not set. Register a public app at "
            "https://www.pathofexile.com/my-account/applications and set its client id."
        )
    return cid


def user_agent() -> str:
    """GGG asks for an identifiable User-Agent: OAuth {clientId}/{version} (contact: ...)."""
    contact = os.environ.get("POE_CONTACT", "unset-contact")
    return f"OAuth {client_id()}/0.1.0 (contact: {contact})"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_pkce() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(48))  # 64 chars, well above RFC 7636's 32-byte minimum
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def load_token() -> dict[str, Any] | None:
    if not TOKEN_FILE.exists():
        return None
    return json.loads(TOKEN_FILE.read_text(encoding="utf-8"))


def save_token(token: dict[str, Any]) -> None:
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    token = dict(token)
    token["obtained_at"] = int(time.time())
    TOKEN_FILE.write_text(json.dumps(token, indent=2), encoding="utf-8")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass  # Windows ignores POSIX modes; the file sits in the user profile


def _post_token(form: dict[str, str]) -> dict[str, Any]:
    resp = httpx.post(
        TOKEN_URL,
        data=form,
        headers={"User-Agent": user_agent()},
        timeout=30.0,
    )
    if resp.status_code >= 400:
        raise AuthError(f"token request failed: HTTP {resp.status_code} {resp.text[:300]}")
    return resp.json()


def exchange_code(code: str, verifier: str) -> dict[str, Any]:
    token = _post_token(
        {
            "client_id": client_id(),
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "scope": SCOPES,
            "code_verifier": verifier,
        }
    )
    save_token(token)
    return token


def refresh_token() -> dict[str, Any]:
    current = load_token()
    if not current or not current.get("refresh_token"):
        raise AuthError("no refresh token stored; run poe2_auth_login")
    token = _post_token(
        {
            "client_id": client_id(),
            "grant_type": "refresh_token",
            "refresh_token": current["refresh_token"],
        }
    )
    save_token(token)
    return token


def access_token() -> str:
    """A usable access token, refreshing it when it is close to expiry."""
    token = load_token()
    if not token:
        raise AuthError("not signed in; run poe2_auth_login")
    age = time.time() - token.get("obtained_at", 0)
    if age > int(token.get("expires_in", 0)) - 300:
        token = refresh_token()
    return token["access_token"]


class _CallbackState:
    def __init__(self, expected_state: str, verifier: str) -> None:
        self.expected_state = expected_state
        self.verifier = verifier
        self.done = threading.Event()
        self.error: str | None = None
        self.account: str | None = None


_pending: _CallbackState | None = None
_server: HTTPServer | None = None


def _make_handler(state: _CallbackState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
            parsed = urlparse(self.path)
            if parsed.path != REDIRECT_PATH:
                self.send_response(404)
                self.end_headers()
                return
            qs = parse_qs(parsed.query)
            body = b"Signed in to poe2-mcp. You can close this tab."
            try:
                if qs.get("state", [""])[0] != state.expected_state:
                    raise AuthError("state mismatch")
                if "error" in qs:
                    raise AuthError(f"authorization refused: {qs['error'][0]}")
                exchange_code(qs["code"][0], state.verifier)
                body = b"Signed in to poe2-mcp. You can close this tab."
            except Exception as exc:  # surfaced through poe2_auth_status
                state.error = str(exc)
                body = f"Sign-in failed: {exc}".encode()
            finally:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                state.done.set()

        def log_message(self, *args: Any) -> None:  # keep the MCP stdio channel quiet
            return

    return Handler


def start_login(open_browser: bool = True) -> str:
    """Start the local callback server and return the authorization URL."""
    global _pending, _server
    if _server is not None:
        _server.shutdown()
        _server.server_close()
    verifier, challenge = make_pkce()
    state_value = secrets.token_urlsafe(24)
    _pending = _CallbackState(state_value, verifier)
    _server = HTTPServer((REDIRECT_HOST, REDIRECT_PORT), _make_handler(_pending))
    threading.Thread(target=_server.serve_forever, daemon=True).start()

    url = AUTHORIZE_URL + "?" + urlencode(
        {
            "client_id": client_id(),
            "response_type": "code",
            "scope": SCOPES,
            "state": state_value,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    if open_browser:
        webbrowser.open(url)
    return url


def login_status() -> dict[str, Any]:
    """Whether a sign-in is stored and, if one is in progress, how it went."""
    token = load_token()
    out: dict[str, Any] = {"signed_in": bool(token)}
    if token:
        out["account"] = token.get("username")
        out["access_token_expires_in_s"] = max(
            0, int(token.get("obtained_at", 0) + int(token.get("expires_in", 0)) - time.time())
        )
    if _pending is not None:
        if not _pending.done.is_set():
            out["login_in_progress"] = True
        elif _pending.error and not token:
            out["last_login_error"] = _pending.error
    return out
