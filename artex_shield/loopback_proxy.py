"""Loopback relay for the Docker Compose shadow dashboard (v0.5.0).

Why this exists:
  Docker does not publish host ports for containers attached to an
  `internal: true` network. The dashboard therefore stays on the internal
  (no-outbound) network, and this relay is the only component attached to a
  second bridge network that publishes `127.0.0.1:8787` on the host.

What it does:
  Blind TCP byte forwarding `0.0.0.0:8787` (container side) ->
  `artex-shadow-dashboard:8787` over the internal network. It never inspects,
  stores, or modifies payloads and opens no other connections.
"""

from __future__ import annotations

import os
import socket
import sys
import threading

LISTEN_HOST = "0.0.0.0"  # container-internal only; host publish is 127.0.0.1
LISTEN_PORT = int(os.environ.get("ARTEX_RELAY_LISTEN_PORT", "8787"))
UPSTREAM_HOST = os.environ.get("ARTEX_RELAY_UPSTREAM_HOST", "artex-shadow-dashboard")
UPSTREAM_PORT = int(os.environ.get("ARTEX_RELAY_UPSTREAM_PORT", "8787"))
BUF = 65536


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(BUF)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _handle(client: socket.socket) -> None:
    try:
        upstream = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=5)
    except OSError:
        client.close()
        return
    upstream.settimeout(None)
    client.settimeout(None)
    threading.Thread(target=_pipe, args=(client, upstream), daemon=True).start()
    _pipe(upstream, client)
    client.close()
    upstream.close()


def main() -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(64)
    print(
        f"[loopback-relay] :{LISTEN_PORT} -> {UPSTREAM_HOST}:{UPSTREAM_PORT} "
        "(internal network only, payload inspection 0)",
        file=sys.stderr,
        flush=True,
    )
    try:
        while True:
            client, _ = srv.accept()
            threading.Thread(target=_handle, args=(client,), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
