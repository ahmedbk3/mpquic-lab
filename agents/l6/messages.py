"""Building and validating the messages L6 publishes (EXEC_REPORT, annex B.6).

Every message is checked against common/schema.json BEFORE being sent.
"""
import json
from typing import List, Optional

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.l6 import config

SENDER = "L6"


class MessageBuilder:
    def __init__(self, settings=None, schema_path=None):
        self.settings = settings or config.Settings()
        with open(schema_path or config.SCHEMA_PATH, encoding="utf-8") as f:
            self.validator = Draft7Validator(json.load(f))
        self.counter = 0

    def _envelope(
        self,
        msg_type: str,
        payload: dict,
        now_ms: int,
        ttl_ms: Optional[int],
        in_reply_to: Optional[str],
    ) -> dict:
        self.counter += 1
        message = {
            "schema_version": "1.0",
            "msg_type": msg_type,
            "msg_id": "%s-%06d" % (SENDER, self.counter),
            "sender": SENDER,
            "timestamp": int(now_ms),
            "ttl_ms": ttl_ms,
            "in_reply_to": in_reply_to,
            "payload": payload,
        }
        self.validator.validate(message)
        return message

    def exec_report(
        self,
        in_reply_to: Optional[str],
        success: bool,
        installed_rules: List[str],
        now_ms: int,
    ) -> dict:
        """Build and validate an EXEC_REPORT message (annex B.6)."""
        if not isinstance(success, bool):
            raise ValidationError("EXEC_REPORT success must be boolean, got %r" % (success,))
        if not isinstance(installed_rules, list) or not all(isinstance(r, str) for r in installed_rules):
            raise ValidationError("EXEC_REPORT installed_rules must be list[str]")
        payload = {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "success": success,
            "installed_rules": list(installed_rules),
        }
        return self._envelope("EXEC_REPORT", payload, now_ms, None, in_reply_to)
