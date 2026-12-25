import secrets
import time

from fastapi import HTTPException, Request


SESSION_TTL_SECONDS = 1800


def create_web_session(request: Request, operator_session_token: str):
    """Create a server-side web session."""

    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    request.app.state.web_sessions[session_id] = {
        "operator_session_token": operator_session_token,
        "csrf_token": csrf_token,
        "expires_at": time.time() + SESSION_TTL_SECONDS,
    }

    request.session.clear()
    request.session["web_session_id"] = session_id

    return csrf_token


def get_authenticated_operator(request: Request):
    """Validate the web session and the underlying operator session."""

    session_id = request.session.get("web_session_id")

    if not session_id:
        raise HTTPException(status_code=401, detail="Login required.")

    web_session = request.app.state.web_sessions.get(session_id)

    if not web_session:
        raise HTTPException(status_code=401, detail="Invalid session.")

    if time.time() >= web_session["expires_at"]:
        request.app.state.web_sessions.pop(session_id, None)
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session expired.")

    try:
        identity = request.app.state.operator_auth.verify_session(
            web_session["operator_session_token"]
        )
    except Exception:
        request.app.state.web_sessions.pop(session_id, None)
        request.session.clear()
        raise HTTPException(status_code=401, detail="Authentication expired.")

    return identity


def verify_csrf_token(request: Request, submitted_token: str):
    """Validate a submitted CSRF token."""

    session_id = request.session.get("web_session_id")
    web_session = request.app.state.web_sessions.get(session_id)

    if not web_session:
        raise HTTPException(status_code=401, detail="Login required.")

    if not isinstance(submitted_token, str) or not secrets.compare_digest(
        submitted_token,
        web_session["csrf_token"],
    ):
        raise HTTPException(status_code=403, detail="Invalid CSRF token.")


def require_role(request: Request, allowed_roles: set[str]):
    """Require an authenticated operator with an allowed role."""

    identity = get_authenticated_operator(request)

    if identity["role"] not in allowed_roles:
        raise HTTPException(status_code=403, detail="Permission denied.")

    return identity