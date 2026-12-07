"""Building and validating the messages L5 publishes (VERDICT and EVENT).

Every message is checked against common/schema.json BEFORE being published.
"""
import json
from typing import Dict, List, Optional

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.l5 import config

SENDER = "L5"
VALID_STATUSES = ("approved", "corrected", "kept")


class MessageBuilder:
    def __init__(self, settings=None, schema_path=None):
        self.settings = settings or config.Settings()
        with open(schema_path or config.SCHEMA_PATH, encoding="utf-8") as f:
            self.validator = Draft7Validator(json.load(f))
        self.counter = 0

    def _envelope(self, msg_type, payload, now_ms, ttl_ms, in_reply_to=None):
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

    def verdict(
        self,
        in_reply_to: Optional[str],
        status: str,
        split: Dict[int, int],
        violated_rules: List[str],
        now_ms: int,
    ) -> dict:
        """Build and validate a VERDICT message (annex B.1)."""
        if status not in VALID_STATUSES:
            raise ValidationError("invalid VERDICT status: %r" % (status,))
        if sum(split.values()) != 100:
            raise ValidationError("VERDICT split must sum to 100, got %r" % (split,))
        payload = {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "status": status,
            "split": {str(k): int(v) for k, v in sorted(split.items())},
            "violated_rules": list(violated_rules),
        }
        return self._envelope(
            "VERDICT", payload, now_ms, self.settings.verdict_ttl_ms, in_reply_to=in_reply_to
        )

    def event(
        self,
        event_name: str,
        severity: str,
        context: dict,
        now_ms: int,
        path_id: Optional[int] = None,
        in_reply_to: Optional[str] = None,
    ) -> dict:
        """Build and validate an EVENT message (e.g. agent_disagreement)."""
        payload = {
            "path_id": path_id,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": severity,
            "decision": None,
            "event": event_name,
            "context": context,
        }
        return self._envelope("EVENT", payload, now_ms, None, in_reply_to=in_reply_to)
