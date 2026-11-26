"""Building and validating the messages L2 publishes (report 5.1, annex B.1 and B.7).

Every message is checked against common/schema.json BEFORE being sent.
A message that does not validate is never published (it raises ValidationError).
"""
import json

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.l2 import config

SENDER = "L2"


class MessageBuilder:
    def __init__(self, settings=None, schema_path=None):
        self.settings = settings or config.Settings()
        with open(schema_path or config.SCHEMA_PATH) as f:
            self.validator = Draft7Validator(json.load(f))
        # msg_id = "L2-" + a counter that only grows (report 5.1, table 5.1)
        self.counter = 0

    def _envelope(self, msg_type, payload, now_ms, ttl_ms):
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
        self.validator.validate(message)    # raises ValidationError if wrong
        return message

    def path_state(self, snapshot, now_ms):
        """PATH_STATE of one path (annex B.1). `snapshot` comes from PathStats.snapshot()."""
        payload = {
            # the 8 common fields; the security ones are null for L2
            "path_id": snapshot["path_id"],
            "rtt": snapshot["rtt"],
            "loss": snapshot["loss"],
            "bandwidth": snapshot["bandwidth"],
            "risk": None,
            "confidence": snapshot["confidence"],
            "severity": None,
            "decision": None,
            # the 2 fields specific to PATH_STATE
            "jitter": snapshot["jitter"],
            "available": snapshot["available"],
        }
        return self._envelope("PATH_STATE", payload, now_ms, self.settings.ttl_ms)

    def event(self, event_name, snapshot, severity, last_risk_payload, now_ms):
        """EVENT path_down / path_degraded (same shape as annex B.7).

        The context carries the latest path state (and the latest RISK if we
        have one) so that R1 does not need the continuous PATH_STATE flow.
        """
        risk_context = None
        if last_risk_payload is not None:
            risk_context = {"risk": last_risk_payload.get("risk"),
                            "confidence": last_risk_payload.get("confidence")}
        payload = {
            "path_id": snapshot["path_id"],
            "rtt": None, "loss": None, "bandwidth": None,
            "risk": None, "confidence": None,
            "severity": severity,
            "decision": None,
            "event": event_name,
            "context": {
                "path_state": {"rtt": snapshot["rtt"], "loss": snapshot["loss"],
                               "bandwidth": snapshot["bandwidth"]},
                "risk": risk_context,
            },
        }
        return self._envelope("EVENT", payload, now_ms, None)   # ttl null, like B.7
