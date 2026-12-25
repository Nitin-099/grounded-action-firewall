
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from src.web.dependencies import TEMPLATES
from src.web.security import (
    get_authenticated_operator,
    verify_csrf_token,
)


router = APIRouter()


def render_action_page(
    request: Request,
    csrf_token: str,
    result=None,
    error=None,
):
    return TEMPLATES.TemplateResponse(
        request=request,
        name="actions.html",
        context={
            "operator": get_authenticated_operator(request),
            "csrf_token": csrf_token,
            "result": result,
            "error": error,
        },
    )


@router.get("/actions", response_class=HTMLResponse)
async def action_page(request: Request):
    operator = get_authenticated_operator(request)

    session_id = request.session["web_session_id"]
    csrf_token = request.app.state.web_sessions[session_id]["csrf_token"]

    return TEMPLATES.TemplateResponse(
        request=request,
        name="actions.html",
        context={
            "operator": operator,
            "csrf_token": csrf_token,
            "result": None,
            "error": None,
        },
    )


@router.post("/actions", response_class=HTMLResponse)
async def simulate_action(
    request: Request,
    recipient: str = Form(...),
    project_name: str = Form(""),
    team_name: str = Form(""),
    csrf_token: str = Form(...),
):
    get_authenticated_operator(request)
    verify_csrf_token(request, csrf_token)

    session_id = request.session["web_session_id"]
    current_token = request.app.state.web_sessions[session_id]["csrf_token"]

    claims = []

    if project_name.strip():
        claims.append({
            "subject": "Project Name",
            "value": project_name.strip(),
        })

    if team_name.strip():
        claims.append({
            "subject": "Team Name",
            "value": team_name.strip(),
        })

    action = {
        "action_type": "send_email",
        "recipient": recipient.strip(),
        "claims": claims,
    }

    try:
        result = request.app.state.executor.execute(action)

        return render_action_page(
            request,
            current_token,
            result=result,
        )

    except Exception:
        return render_action_page(
            request,
            current_token,
            error="The action could not be processed. Check the application logs.",
        )
