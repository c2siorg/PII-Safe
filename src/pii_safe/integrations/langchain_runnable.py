from __future__ import annotations

from typing import Any

from pii_safe.core.service import PiiSafeService


def build_sanitize_runnable(service: PiiSafeService):
    """Build a small LangChain runnable that sanitizes agent payloads.

    The runnable accepts a dict with:
      - content: str | dict | list
      - operation: privacy policy context
      - incident_id: incident scope for stable pseudonyms
    It returns the same service response object used by the API.
    """
    try:
        from langchain_core.runnables import RunnableLambda
    except Exception as exc:
        raise RuntimeError(
            "langchain-core is not installed. Install with `pip install -e '.[agents]'`."
        ) from exc

    def _sanitize(payload: dict[str, Any]):
        return service.sanitize(
            content=payload["content"],
            operation=payload.get("operation", "analysis"),
            incident_id=payload.get("incident_id", "default"),
        )

    return RunnableLambda(_sanitize)
