
import secrets

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from src.firewall.operator_auth import AuthenticationError
from src.web.dependencies import TEMPLATES
from src.web.security import (
    create_web_session,
    get_authenticated_operator,
    verify_csrf_token,
)


router = APIRouter()


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if request.session.get("web_session_id"):
        try:
            get_authenticated_operator(request)
            return RedirectResponse("/", status_code=303)
        except Exception:
            request.session.clear()

    csrf_token = secrets.token_urlsafe(32)
    request.session["login_csrf_token"] = csrf_token

    return TEMPLATES.TemplateResponse(
        request=request,
        name="login.html",
        context={"csrf_token": csrf_token},
    )


@router.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
):
    expected_token = request.session.get("login_csrf_token")

    if (
        not isinstance(expected_token, str)
        or not secrets.compare_digest(expected_token, csrf_token)
    ):
        return TEMPLATES.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "csrf_token": secrets.token_urlsafe(32),
                "error": "Invalid login request. Please try again.",
            },
            status_code=403,
        )

    try:
        result = request.app.state.operator_auth.login(
            username,
            password,
        )

        create_web_session(
            request,
            result["session_token"],
        )

        return RedirectResponse("/", status_code=303)

    except AuthenticationError:
        new_token = secrets.token_urlsafe(32)
        request.session.clear()
        request.session["login_csrf_token"] = new_token

        return TEMPLATES.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "csrf_token": new_token,
                "error": "Invalid username or password.",
            },
            status_code=401,
        )


@router.post("/logout")
async def logout(
    request: Request,
    csrf_token: str = Form(...),
):
    verify_csrf_token(request, csrf_token)

    session_id = request.session.get("web_session_id")
    web_session = request.app.state.web_sessions.pop(
        session_id,
        None,
    )

    if web_session:
        try:
            request.app.state.operator_auth.revoke_session(
                web_session["operator_session_token"]
            )
        except AuthenticationError:
            pass

    request.session.clear()

    return RedirectResponse("/login", status_code=303)
