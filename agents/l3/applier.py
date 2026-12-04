"""Split applier abstraction for L3.

L3 only applies a split AFTER L5 returns a VERDICT. The actual Multipath QUIC
integration (picoquic) belongs to stage S6; until then, LogApplier logs each
applied split.
"""
import logging
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Tuple

log = logging.getLogger("L3.applier")


class Applier(ABC):
    """Abstract interface for applying a L5-validated split."""

    @abstractmethod
    def apply(self, split: Dict[int, int], verdict: Optional[dict] = None) -> None:
        """Apply the validated traffic split (summing to 100)."""


class LogApplier(Applier):
    """Default applier: logs the applied split and records history for inspection."""

    def __init__(self):
        self.last_split: Optional[Dict[int, int]] = None
        self.history: List[Tuple[Dict[int, int], Optional[str]]] = []

    def apply(self, split: Dict[int, int], verdict: Optional[dict] = None) -> None:
        self.last_split = dict(split)
        verdict_id = verdict.get("msg_id") if verdict else None
        status = verdict.get("payload", {}).get("status") if verdict else None
        self.history.append((dict(split), verdict_id))
        log.info("applied split=%s (verdict=%s status=%s)", split, verdict_id, status)


class PicoquicApplier(Applier):
    """Stub for stage S6 (Multipath QUIC path weight application)."""

    def __init__(self, *args, **kwargs):
        # TODO (stage S6): connect to picoquic multipath weight/scheduler control API.
        raise NotImplementedError(
            "PicoquicApplier is not implemented yet: it depends on stage S6 "
            "(Multipath QUIC deployment)."
        )

    def apply(self, split: Dict[int, int], verdict: Optional[dict] = None) -> None:
        # TODO (stage S6): push path weights to picoquic.
        raise NotImplementedError("PicoquicApplier depends on stage S6.")
