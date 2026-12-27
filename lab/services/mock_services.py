"""Lightweight stdlib mock services for the isolated NetStitch Docker lab (§7.2)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import socket
import threading

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_H2_SETTINGS_FRAME = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"


def _handle_echo(conn: socket.socket) -> None:
    data = conn.recv(1024)
    if data:
        conn.sendall(b"ECHO:" + data[:64])


def _handle_h2c(conn: socket.socket) -> None:
    data = conn.recv(1024)
    if data.startswith(b"PRI * HTTP/2.0"):
        conn.sendall(_H2_SETTINGS_FRAME)
    else:
        conn.sendall(b"NON-H2C\r\n")


def _handle_ws(conn: socket.socket) -> None:
    raw = conn.recv(2048).decode("iso-8859-1", errors="replace")
    headers: dict[str, str] = {}
    for line in raw.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if headers.get("upgrade", "").lower() == "websocket" and "sec-websocket-key" in headers:
        accept_src = (headers["sec-websocket-key"] + _WS_GUID).encode("ascii")
        accept = base64.b64encode(hashlib.sha1(accept_src).digest()).decode("ascii")
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        conn.sendall(resp.encode("ascii"))
    else:
        conn.sendall(
            b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )


def _serve(mode: str, host: str, port: int) -> None:
    handler = {"echo": _handle_echo, "ws": _handle_ws, "h2c": _handle_h2c}[mode]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(32)
        print(f"mock {mode} server listening on {host}:{port}", flush=True)
        while True:
            conn, _ = srv.accept()

            def _worker(sock: socket.socket = conn) -> None:
                with sock:
                    sock.settimeout(3.0)
                    try:
                        handler(sock)
                    except OSError:
                        pass

            threading.Thread(target=_worker, daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="NetStitch Docker lab mock service")
    parser.add_argument("mode", choices=["echo", "ws", "h2c"])
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    _serve(args.mode, args.host, args.port)


if __name__ == "__main__":
    main()
