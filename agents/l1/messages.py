"""Building and validating the messages L1 publishes (report 5.1, annex B).

RISK   : one per path and per period (annex B example "L1-000482").
EVENT  : "risk_high", once when a path's risk becomes high (annex B example "L1-000483"),
         "risk_cleared", once when that path is calm again (report 4.1.2, for R1).
Every message is checked against common/schema.json BEFORE being sent.
"""
import json

from jsonschema import Draft7Validator, ValidationError  # noqa: F401  (re-exported)

from agents.l1 import config

SENDER = "L1"


class MessageBuilder:
    def __init__(self, settings=None, schema_path=None):
        self.settings = settings or config.Settings()
        with open(schema_path or config.SCHEMA_PATH) as f:
            self.validator = Draft7Validator(json.load(f))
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

    def risk(self, path_id, risk, conf, severity, decision, now_ms, extra=None):
        """RISK of one path. The network fields are null for L1 (they belong to L2)."""
        payload = {
            "path_id": path_id,
            "rtt": None, "loss": None, "bandwidth": None,
            "risk": round(float(risk), 4),
            "confidence": round(float(conf), 3),
            "severity": severity,
            "decision": decision,
        }
        # extra L1 details (p_attack, attack_family, flows); the schema allows extra fields
        payload.update(extra or {})
        return self._envelope("RISK", payload, now_ms, self.settings.ttl_ms)

    def risk_high_event(self, path_id, risk_payload, path_state_payload, now_ms,
                        renewal=False):
        """EVENT risk_high for R1 (annex B). The context carries the latest PATH_STATE
        of the path (from L2, if known) and the current risk."""
        return self._risk_event("risk_high", "high", path_id, risk_payload,
                                path_state_payload, now_ms, renewal)

    def risk_cleared_event(self, path_id, risk_payload, path_state_payload, now_ms):
        """EVENT risk_cleared for R1: the attack on this path is over."""
        return self._risk_event("risk_cleared", "low", path_id, risk_payload,
                                path_state_payload, now_ms)

    def _risk_event(self, name, severity, path_id, risk_payload, path_state_payload, now_ms,
                    renewal=False):
        path_state = None
        if path_state_payload is not None:
            path_state = {k: path_state_payload.get(k) for k in ("rtt", "loss", "bandwidth")}
        payload = {
            "path_id": path_id,
            "rtt": None, "loss": None, "bandwidth": None,
            "risk": None, "confidence": None,
            "severity": severity,
            "decision": None,
            "event": name,
            "context": {
                "path_state": path_state,
                "risk": {"risk": risk_payload["risk"], "confidence": risk_payload["confidence"]},
            },
        }
        if renewal:
            payload["context"]["renewal"] = True
        return self._envelope("EVENT", payload, now_ms, None)   # ttl null, like annex B
