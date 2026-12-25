
import secrets

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from src.firewall.operator_auth import OperatorAuth
from src.firewall.approval import ApprovalStore
from src.firewall.engine import FirewallEngine
from src.firewall.executor import SecureExecutor

from src.web.routes.auth import router as auth_router
from src.web.routes.dashboard import router as dashboard_router
from src.web.routes.actions import router as actions_router
from src.web.routes.approvals import router as approvals_router
from src.web.routes.audit import router as audit_router


def create_app() -> FastAPI:
    app = FastAPI(
        title="Grounded Action Firewall",
        description="A security layer for evidence-grounded agent actions.",
        version="1.0.0",
    )

    app.add_middleware(
        SessionMiddleware,
        secret_key=secrets.token_urlsafe(32),
        session_cookie="gaf_session",
        max_age=1800,
        same_site="lax",
        https_only=False,
    )

    app.state.web_sessions = {}

    operator_auth = OperatorAuth()

    approval_store = ApprovalStore(
        operator_auth=operator_auth
    )

    firewall = FirewallEngine()

    executor = SecureExecutor(
        firewall=firewall,
        approval_store=approval_store,
    )

    app.state.operator_auth = operator_auth
    app.state.approval_store = approval_store
    app.state.firewall = firewall
    app.state.executor = executor

    app.include_router(auth_router)
    app.include_router(dashboard_router)
    app.include_router(actions_router)
    app.include_router(approvals_router)
    app.include_router(audit_router)

    @app.get("/health")
    async def health_check():
        return {
            "status": "healthy",
            "application": "Grounded Action Firewall",
            "execution_mode": "SIMULATION_ONLY",
        }

    return app


app = create_app()
