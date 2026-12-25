
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from src.web.dependencies import TEMPLATES
from src.web.security import get_authenticated_operator


router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    operator = get_authenticated_operator(request)

    return TEMPLATES.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "operator": operator,
        },
    )
