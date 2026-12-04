"""Building and validating the messages L3 publishes (PROPOSAL and EVENT).

Every message is checked against common/schema.json BEFORE being sent.
"""
import json
from typing import Dict, Optional

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.l3 import config

SENDER = "L3"
VALID_ACTIONS = ("prefer", "normal", "degrade", "remove")


class MessageBuilder:
    def __init__(self, settings=None, schema_path=None):
        self.settings = settings or config.Settings()
        with open(schema_path or config.SCHEMA_PATH, encoding="utf-8") as f:
            self.validator = Draft7Validator(json.load(f))
        self.counter = 0

    def _envelope(self, msg_type: str, payload: dict, now_ms: int, ttl_ms: Optional[int]) -> dict:
        self.counter += 1
        message = {
            "schema_version": "1.0",
            "msg_type": msg_type,
            "msg_id": "%s-%06d" % (SENDER, self.counter),
            "sender": SENDER,
            "timestamp": int(now_ms),
            "ttl_ms": ttl_ms,
            "in_reply_to": None,
            "payload": payload,
        }
        self.validator.validate(message)
        return message

    def proposal(
        self,
        split: Dict[int, int],
        actions: Dict[int, str],
        params_version: int,
        now_ms: int,
    ) -> dict:
        """Build and validate a PROPOSAL message (annex B.4)."""
        if sum(split.values()) != 100:
            raise ValidationError("PROPOSAL split must sum to 100, got %r" % (split,))
        for pid, act in actions.items():
            if act not in VALID_ACTIONS:
                raise ValidationError("invalid action %r for path %s" % (act, pid))
        payload = {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "split": {str(k): int(v) for k, v in sorted(split.items())},
            "actions": {str(k): str(v) for k, v in sorted(actions.items())},
            "params_version": int(params_version),
        }
        return self._envelope("PROPOSAL", payload, now_ms, self.settings.ttl_ms)

    def no_path_event(self, severity: str, context: dict, now_ms: int) -> dict:
        """Build and validate EVENT no_path."""
        payload = {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": severity,
            "decision": None,
            "event": "no_path",
            "context": context,
        }
        return self._envelope("EVENT", payload, now_ms, None)
