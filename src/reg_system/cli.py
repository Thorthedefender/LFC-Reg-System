"""Independent local Registration-System entry point; no production listener."""
import argparse
import json
from pathlib import Path
import signal
import sys
from .bootstrap import verified_foundation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--foundation-candidate", required=True, type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("command", choices=("doctor", "serve"))
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("Port outside local range.")
    try:
        with verified_foundation(args.foundation_candidate):
            from lfc_foundation.config import load_config
            from .runtime import RegRuntime
            from .http_server import LocalServer
            runtime = RegRuntime(load_config(args.config))
            try:
                if not runtime.start()["ready"]:
                    raise ValueError("Registration runtime not ready.")
                if args.command == "doctor":
                    print(json.dumps(runtime.report()[1], sort_keys=True))
                    return 0
                with LocalServer(args.port, runtime) as server:
                    print(json.dumps({"service": "LFC-Reg-System", "host": "127.0.0.1",
                                      "port": server.server_port, "profile": runtime.profile}), flush=True)
                    # SIGTERM/KeyboardInterrupt terminate the local fixture without modifying external services.
                    def stop(_signum, _frame):
                        raise KeyboardInterrupt
                    signal.signal(signal.SIGTERM, stop)
                    try:
                        server.serve_forever(poll_interval=0.1)
                    except KeyboardInterrupt:
                        pass
                return 0
            finally:
                runtime.stop()
    except (OSError, ValueError, RuntimeError):
        print('{"code":"REG_START_FAILED"}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
