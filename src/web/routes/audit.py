
import json
import sqlite3

from contextlib import closing
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from src.firewall.audit import AuditLog
from src.firewall.audit_checkpoint import AuditCheckpointManager
from src.web.dependencies import TEMPLATES
from src.web.security import require_role


router = APIRouter()


def format_timestamp(timestamp):
    """Convert Unix timestamps into readable UTC dates."""

    return datetime.fromtimestamp(
        timestamp,
        tz=timezone.utc,
    ).strftime("%d %b %Y, %H:%M:%S UTC")


@router.get("/audit", response_class=HTMLResponse)
async def audit_explorer(request: Request):

    operator = require_role(
        request,
        {"admin", "reviewer"},
    )

    database_path = request.app.state.approval_store.database_path

    audit_log = AuditLog(database_path=database_path)

    # Verify the hash-chained audit history.
    audit_result = audit_log.verify()

    # Read the latest 100 events without modifying the database.
    with closing(
        sqlite3.connect(str(database_path))
    ) as connection:

        connection.row_factory = sqlite3.Row

        total_events = connection.execute(
            "SELECT COUNT(*) FROM audit_events"
        ).fetchone()[0]

        rows = connection.execute(
            """
            SELECT
                sequence,
                event_id,
                timestamp,
                event_type,
                actor_id,
                details_json,
                previous_hash,
                event_hash
            FROM audit_events
            ORDER BY sequence DESC
            LIMIT 100
            """
        ).fetchall()

    events = []

    for row in reversed(rows):
        try:
            details = json.loads(row["details_json"])
        except (TypeError, ValueError):
            details = {
                "error": "Event details could not be decoded."
            }

        events.append({
            "sequence": row["sequence"],
            "event_id": row["event_id"],
            "timestamp": format_timestamp(row["timestamp"]),
            "event_type": row["event_type"],
            "actor_id": row["actor_id"] or "System",
            "details": details,
            "previous_hash": row["previous_hash"],
            "event_hash": row["event_hash"],
        })

    # Verify signed checkpoints when the public key is configured.
    checkpoint_manager = AuditCheckpointManager(
        database_path=database_path,
    )

    if checkpoint_manager.public_key_path.is_file():
        checkpoint_result = checkpoint_manager.verify()
        checkpoint_configured = True
    else:
        checkpoint_result = {
            "valid": None,
            "reason": "Checkpoint verification is not configured: public key not found.",
            "checked_checkpoints": 0,
        }
        checkpoint_configured = False

    return TEMPLATES.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "operator": operator,
            "events": events,
            "total_events": total_events,
            "audit_result": audit_result,
            "checkpoint_result": checkpoint_result,
            "checkpoint_configured": checkpoint_configured,
        },
    )
