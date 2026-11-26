"""The ZeroMQ bus: an XSUB/XPUB proxy (report 5.2). Start it ONCE, before the agents.

    python3 -m tools.bus_proxy

Agents publish to tcp://127.0.0.1:5555 and subscribe on tcp://127.0.0.1:5556.
(If the team already has its own proxy, do not start this one.)
"""
import argparse
import logging

from common import bus


def main():
    parser = argparse.ArgumentParser(description="ZeroMQ XSUB/XPUB proxy of the agent bus")
    parser.add_argument("--pub", default=bus.PUBLISH_ENDPOINT, help="where agents publish (XSUB)")
    parser.add_argument("--sub", default=bus.SUBSCRIBE_ENDPOINT, help="where agents subscribe (XPUB)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    print("bus proxy: publish on %s, subscribe on %s (Ctrl+C to stop)" % (args.pub, args.sub))
    try:
        bus.run_proxy(args.pub, args.sub)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
