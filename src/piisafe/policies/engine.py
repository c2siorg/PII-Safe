import yaml
import os
from typing import Optional


class PolicyEngine:
    VALID_ACTIONS = {"allow", "redact", "pseudonymize", "block"}

    def __init__(self, policy_name: str = "default"):
        self._rules: dict[str, dict[str, str]] = {}
        self._fallback = "redact"
        self._load(policy_name)

    def _load(self, policy_name: str):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        project_root = os.path.abspath(os.path.join(base_dir, "..", "..", ".."))
        policy_path = os.path.join(project_root, "policies", f"{policy_name}.yaml")

        if not os.path.exists(policy_path):
            raise FileNotFoundError(
                f"Policy file not found: {policy_path}"
            )

        with open(policy_path, "r") as f:
            data = yaml.safe_load(f)

        self._fallback = data.get("defaults", {}).get("fallback_action", "redact")

        for entry in data.get("policies", []):
            op = entry.get("operation", "").lower()
            self._rules[op] = {
                k.upper(): v.lower()
                for k, v in entry.get("rules", {}).items()
            }

    def resolve(self, entity_type: str, operation: str = "analysis") -> str:
        op_rules = self._rules.get(operation.lower(), {})
        action = op_rules.get(entity_type.upper(), self._fallback)
        if action not in self.VALID_ACTIONS:
            return self._fallback
        return action
