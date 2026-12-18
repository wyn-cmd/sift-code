#!/usr/bin/env python3
"""Forward localhost TCP to the lab model relay's Unix socket."""
import os
import socket
import sys
import threading


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client: socket.socket, sock_path: str) -> None:
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(sock_path)
    except OSError:
        client.close()
        return
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    pump(upstream, client)
    try:
        client.close()
    finally:
        upstream.close()


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: forward.py <unix-socket> <listen-host> <listen-port>")
    sock_path, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    if not os.path.exists(sock_path):
        raise SystemExit(f"model relay socket missing: {sock_path}")
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(64)
    print(f"forwarding {host}:{port} -> {sock_path}", flush=True)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client, sock_path), daemon=True).start()


if __name__ == "__main__":
    main()
