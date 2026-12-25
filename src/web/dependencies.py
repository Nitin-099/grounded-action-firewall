from pathlib import Path

from fastapi.templating import Jinja2Templates


PROJECT_ROOT = Path(__file__).resolve().parents[2]

TEMPLATES = Jinja2Templates(
    directory=str(PROJECT_ROOT / "templates")
)