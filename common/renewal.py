"""When must an EVENT be sent a second time? (report 5.4)

R1's parameters have a limited validity. If the condition that triggered them
(attack, degradation, refusals) is still there shortly before they expire, the
agent that sent the event sends it again, marked context.renewal = true.
Without parameters in force (R1 absent), nothing is ever repeated.
"""

RENEW_MARGIN_MS = 800    # send again when less than this remains   [to calibrate]
MIN_BETWEEN_MS = 500     # but never twice in a shorter time        [to calibrate]


def renewal_due(params_expiry_ms, last_sent_ms, now_ms):
    if params_expiry_ms is None or last_sent_ms is None:
        return False
    remaining = params_expiry_ms - now_ms
    return (0 <= remaining <= RENEW_MARGIN_MS      # still in force, but not for long
            and now_ms - last_sent_ms >= MIN_BETWEEN_MS)
