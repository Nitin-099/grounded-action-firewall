
import re

import pytest
from fastapi.testclient import TestClient

from src.web.application import create_app


@pytest.fixture
def client():
    app = create_app()

    with TestClient(app) as test_client:
        yield test_client


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["execution_mode"] == "SIMULATION_ONLY"


def test_login_page_is_accessible(client):
    response = client.get("/login")

    assert response.status_code == 200
    assert "Grounded Action Firewall" in response.text


def test_dashboard_requires_login(client):
    response = client.get("/")

    assert response.status_code == 401


def test_action_simulator_requires_login(client):
    response = client.get("/actions")

    assert response.status_code == 401


def test_approval_center_requires_login(client):
    response = client.get("/approvals")

    assert response.status_code == 401


def test_audit_explorer_requires_login(client):
    response = client.get("/audit")

    assert response.status_code == 401


def test_login_with_invalid_credentials_is_rejected(client):
    response = client.get("/login")

    assert response.status_code == 200

    csrf_match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.text,
    )

    assert csrf_match is not None

    csrf_token = csrf_match.group(1)

    login_response = client.post(
        "/login",
        data={
            "username": "invalid_operator",
            "password": "WrongPassword123!",
            "csrf_token": csrf_token,
        },
    )

    assert login_response.status_code == 401
    assert "Invalid username or password." in login_response.text

def test_login_rejects_invalid_csrf_token(client):
    response = client.get("/login")

    assert response.status_code == 200

    login_response = client.post(
        "/login",
        data={
            "username": "invalid_operator",
            "password": "WrongPassword123!",
            "csrf_token": "forged-csrf-token",
        },
    )

    assert login_response.status_code == 403
    assert "Invalid login request" in login_response.text