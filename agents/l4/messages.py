"""Building and validating the messages L4 publishes (ADMISSIBLE_PATHS, EVENT).

Every message is checked against common/schema.json BEFORE being sent.
"""
import json
from typing import List, Optional

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.l4 import config

SENDER = "L4"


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

    def admissible_path(
        self,
        path_id: int,
        links: List[str],
        cost: float,
        decision: Optional[str],
        now_ms: int,
    ) -> dict:
        """ADMISSIBLE_PATHS for one path (annex B.3)."""
        payload = {
            "path_id": int(path_id),
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": decision,
            "links": list(links),
            "cost": round(float(cost), 6),
        }
        return self._envelope("ADMISSIBLE_PATHS", payload, now_ms, self.settings.ttl_ms)

    def admissible_empty(self, now_ms: int) -> dict:
        """ADMISSIBLE_PATHS marker published when zero paths are admissible."""
        payload = {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "links": [],
            "cost": None,
        }
        return self._envelope("ADMISSIBLE_PATHS", payload, now_ms, self.settings.ttl_ms)

    def topology_change_event(
        self,
        severity: str,
        context: dict,
        now_ms: int,
        path_id: Optional[int] = None,
    ) -> dict:
        """EVENT topology_change."""
        payload = {
            "path_id": path_id,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": severity,
            "decision": None,
            "event": "topology_change",
            "context": context,
        }
        return self._envelope("EVENT", payload, now_ms, None)
