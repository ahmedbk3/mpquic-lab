"""Small helpers around ZeroMQ for the local message bus (report section 5.2).

How the bus works
-----------------
* A proxy sits in the middle with two sockets:
    - XSUB: every agent PUBLISHES to it,
    - XPUB: every agent SUBSCRIBES on it.
* One message = two ZeroMQ frames: [topic, json].
  The topic is the msg_type ("PATH_STATE", "RISK", "EVENT", ...), so an agent
  only receives the types it subscribed to.

!! The two-frame layout is MY CHOICE (the report only says "msg_type is the
subscription topic"). Check that the other agents use the same layout.
"""
import json
import logging

import zmq

log = logging.getLogger("bus")

# Agents publish here (the proxy's XSUB side) ...
PUBLISH_ENDPOINT = "tcp://127.0.0.1:5555"
# ... and subscribe here (the proxy's XPUB side).
SUBSCRIBE_ENDPOINT = "tcp://127.0.0.1:5556"


def run_proxy(publish_endpoint=PUBLISH_ENDPOINT, subscribe_endpoint=SUBSCRIBE_ENDPOINT):
    """Run the XSUB/XPUB proxy. This call never returns."""
    context = zmq.Context.instance()
    xsub = context.socket(zmq.XSUB)
    xsub.bind(publish_endpoint)
    xpub = context.socket(zmq.XPUB)
    xpub.bind(subscribe_endpoint)
    zmq.proxy(xsub, xpub)


def make_publisher(endpoint=PUBLISH_ENDPOINT):
    """Create a PUB socket connected to the proxy."""
    sock = zmq.Context.instance().socket(zmq.PUB)
    sock.setsockopt(zmq.LINGER, 200)  # wait at most 0.2 s for unsent messages at close
    sock.connect(endpoint)
    return sock


def make_subscriber(topics, endpoint=SUBSCRIBE_ENDPOINT):
    """Create a SUB socket connected to the proxy.

    topics: list of msg_type strings, or [""] to receive everything.
    """
    sock = zmq.Context.instance().socket(zmq.SUB)
    sock.setsockopt(zmq.LINGER, 0)
    sock.connect(endpoint)
    for topic in topics:
        sock.setsockopt_string(zmq.SUBSCRIBE, topic)
    return sock


def publish(sock, message):
    """Send one message (a dict). The topic is message["msg_type"]."""
    topic = message["msg_type"].encode()
    sock.send_multipart([topic, json.dumps(message, separators=(",", ":")).encode()])


def receive(sock, timeout_ms=0):
    """Wait up to timeout_ms for a message. Returns the dict, or None.

    timeout_ms=0 means "do not wait": useful to drain the queue in a loop.
    """
    if not sock.poll(timeout_ms):
        return None
    _topic, raw = sock.recv_multipart()
    try:
        return json.loads(raw)
    except ValueError:
        log.warning("received a message that is not valid JSON, ignored")
        return None
