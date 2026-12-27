"""Public health-check endpoint."""

from fastapi import APIRouter

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check() -> dict[str, str]:
    """Report basic server liveness without revealing configuration or DB details."""
    return {"status": "ok"}
