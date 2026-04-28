"""Tiny LangChain runnable demo for PII-Safe.

Install the optional extra first:
    pip install -e ".[agents]"
"""

from pii_safe.core.service import PiiSafeService
from pii_safe.integrations.langchain_runnable import build_sanitize_runnable


if __name__ == "__main__":
    service = PiiSafeService()
    runnable = build_sanitize_runnable(service)

    result = runnable.invoke(
        {
            "content": {
                "user": "Asha",
                "email": "asha@example.com",
                "source_ip": "203.0.113.42",
            },
            "operation": "analysis",
            "incident_id": "demo-1",
        }
    )

    print(result.model_dump())
