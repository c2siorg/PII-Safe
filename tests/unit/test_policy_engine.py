from pathlib import Path

from pii_safe.policies.engine import PolicyEngine


def test_export_blocks_email():
    engine = PolicyEngine(Path("src/pii_safe/policies/default_policy.yaml"))
    decision = engine.decide("export", "EMAIL", "payload.email")
    assert decision.action.value == "block"


def test_allowlist_wins_for_tenant_id():
    engine = PolicyEngine(Path("src/pii_safe/policies/default_policy.yaml"))
    decision = engine.decide("export", "CUSTOMER_ID", "metadata.tenant_id")
    assert decision.action.value == "allow"
