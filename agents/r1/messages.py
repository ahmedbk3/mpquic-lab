"""Messages built by R1 and by the relay (report 5.1, annex B.8 and B.9).

Every message is checked against common/schema.json BEFORE being sent.
"""
import json

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.r1 import config

# the 8 common payload fields, all null by default
COMMON = ("path_id", "rtt", "loss", "bandwidth", "risk", "confidence", "severity", "decision")


class MessageBuilder:
    def __init__(self, sender, schema_path=None):
        """sender: "R1" or "RELAIS"."""
        self.sender = sender
        with open(schema_path or config.SCHEMA_PATH, encoding="utf-8") as f:
            self.validator = Draft7Validator(json.load(f))
        self.counter = 0

    def _envelope(self, msg_type, now_ms, ttl_ms=None, in_reply_to=None, **fields):
        self.counter += 1
        payload = dict.fromkeys(COMMON)
        payload.update(fields)
        message = {
            "schema_version": "1.0",
            "msg_type": msg_type,
            "msg_id": "%s-%06d" % (self.sender, self.counter),
            "sender": self.sender,
            "timestamp": int(now_ms),
            "ttl_ms": ttl_ms,
            "in_reply_to": in_reply_to,
            "payload": payload,
        }
        self.validator.validate(message)      # raises ValidationError if wrong
        return message

    def params_update(self, version, values, ttl_ms, path_id, in_reply_to, now_ms):
        """`values` is a dict with the keys weights, seuils and lambda."""
        return self._envelope(
            "PARAMS_UPDATE", now_ms, ttl_ms, in_reply_to,
            path_id=path_id, params_version=version,
            weights=dict(values["weights"]), seuils=dict(values["seuils"]),
            **{"lambda": values["lambda"]})

    def heartbeat(self, now_ms, in_reply_to=None):
        return self._envelope("HEARTBEAT", now_ms, in_reply_to=in_reply_to)

    def agent_silent(self, agent, silent_ms, last_type, now_ms):
        """EVENT sent by the relay when an agent stops talking (table 5.4)."""
        return self._envelope(
            "EVENT", now_ms, severity="high", event="agent_silent",
            context={"agent": agent, "silent_ms": int(silent_ms), "last_msg_type": last_type})
