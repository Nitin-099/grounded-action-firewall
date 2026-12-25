
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from src.firewall.approval import ApprovalError
from src.web.dependencies import TEMPLATES
from src.web.security import (
    get_authenticated_operator,
    verify_csrf_token,
)


router = APIRouter()


def get_operator_session_data(request: Request):
    """Retrieve the server-side operator session."""

    get_authenticated_operator(request)

    session_id = request.session.get("web_session_id")
    web_session = request.app.state.web_sessions.get(session_id)

    if not web_session:
        raise HTTPException(
            status_code=401,
            detail="Login required.",
        )

    return (
        web_session["operator_session_token"],
        web_session["csrf_token"],
    )


def get_pending_requests(request: Request, session_token: str):
    """Load pending requests for an authorized reviewer."""

    try:
        return request.app.state.approval_store.list_pending(
            session_token
        )
    except ApprovalError as exc:
        raise HTTPException(
            status_code=403,
            detail=str(exc),
        ) from exc


def render_approval_page(
    request: Request,
    result=None,
    error=None,
    message=None,
):
    operator = get_authenticated_operator(request)
    session_token, csrf_token = get_operator_session_data(request)

    pending_requests = get_pending_requests(
        request,
        session_token,
    )

    return TEMPLATES.TemplateResponse(
        request=request,
        name="approvals.html",
        context={
            "operator": operator,
            "csrf_token": csrf_token,
            "pending_requests": pending_requests,
            "result": result,
            "error": error,
            "message": message,
        },
    )


@router.get("/approvals", response_class=HTMLResponse)
async def approval_center(request: Request):
    return render_approval_page(request)


@router.post("/approvals/{approval_id}/approve")
async def approve_request(
    request: Request,
    approval_id: str,
    reason: str = Form(...),
    csrf_token: str = Form(...),
):
    session_token, _ = get_operator_session_data(request)
    verify_csrf_token(request, csrf_token)

    if not reason.strip():
        raise HTTPException(
            status_code=400,
            detail="An approval reason is required.",
        )

    pending_requests = get_pending_requests(
        request,
        session_token,
    )

    approval_request = next(
        (
            item
            for item in pending_requests
            if item["approval_id"] == approval_id
        ),
        None,
    )

    if approval_request is None:
        raise HTTPException(
            status_code=404,
            detail="Pending approval request not found.",
        )

    if not approval_request["action_available"]:
        raise HTTPException(
            status_code=409,
            detail="Original action is unavailable for this legacy request.",
        )

    try:
        approval = request.app.state.approval_store.approve(
            approval_id=approval_id,
            session_token=session_token,
            reason=reason.strip(),
        )

        # Re-evaluate and consume the one-time authorization through
        # the existing SecureExecutor. Execution remains simulation-only.
        result = request.app.state.executor.execute(
            action=approval_request["action"],
            approval_id=approval_id,
            authorization_token=approval["authorization_token"],
        )

        return render_approval_page(
            request,
            result=result,
            message="Approval decision recorded.",
        )

    except ApprovalError as exc:
        return render_approval_page(
            request,
            error=str(exc),
        )


@router.post("/approvals/{approval_id}/reject")
async def reject_request(
    request: Request,
    approval_id: str,
    reason: str = Form(...),
    csrf_token: str = Form(...),
):
    session_token, _ = get_operator_session_data(request)
    verify_csrf_token(request, csrf_token)

    if not reason.strip():
        raise HTTPException(
            status_code=400,
            detail="A rejection reason is required.",
        )

    try:
        request.app.state.approval_store.reject(
            approval_id=approval_id,
            session_token=session_token,
            reason=reason.strip(),
        )

        return render_approval_page(
            request,
            message="Approval request rejected.",
        )

    except ApprovalError as exc:
        return render_approval_page(
            request,
            error=str(exc),
        )
