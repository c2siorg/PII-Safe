from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from pii_safe.core.models import Action


@dataclass(frozen=True)
class PolicyDecision:
    action: Action
    reason: str


class PolicyEngine:
    def __init__(self, policy_path: Path):
        with policy_path.open("r", encoding="utf-8") as f:
            self._policy = yaml.safe_load(f)

    def decide(self, context: str, entity_type: str, field_path: str) -> PolicyDecision:
        for allowlist in self._policy.get("allowlists", []):
            path_pattern = allowlist.get("field_path_regex", "")
            allowed_types = set(allowlist.get("entity_types", []))
            if re.search(path_pattern, field_path) and entity_type in allowed_types:
                return PolicyDecision(action=Action.allow, reason="allowlist")

        context_config = self._policy.get("contexts", {}).get(context)
        if not context_config:
            context_config = self._policy.get("contexts", {}).get("analysis", {})

        default_action = Action(context_config.get("default", "redact"))
        specific_action = context_config.get("rules", {}).get(entity_type)
        if specific_action:
            return PolicyDecision(action=Action(specific_action), reason="rule")
        return PolicyDecision(action=default_action, reason="context-default")
