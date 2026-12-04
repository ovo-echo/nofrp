#!/usr/bin/env python3
"""TCP + UDP echo server used by the NoFRP integration tests.

Binds 0.0.0.0:<port> in whatever network namespace it is started in, prints a
line for every connection/datagram (including the observed peer address) so
tests can verify source address transparency.
"""
import argparse
import socket
import sys
import threading


def log(msg):
    print(msg, flush=True)


def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    log(f"tcp listening on 0.0.0.0:{port}")
    while True:
        c, addr = s.accept()
        log(f"tcp accept peer={addr[0]}:{addr[1]}")
        threading.Thread(target=tcp_conn, args=(c, addr), daemon=True).start()


def tcp_conn(c, addr):
    try:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(data)
    except OSError:
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass


def udp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    log(f"udp listening on 0.0.0.0:{port}")
    while True:
        data, addr = s.recvfrom(65536)
        log(f"udp recv peer={addr[0]}:{addr[1]} len={len(data)}")
        s.sendto(data, addr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=7000)
    ap.add_argument("--tcp", action="store_true")
    ap.add_argument("--udp", action="store_true")
    args = ap.parse_args()
    if not args.tcp and not args.udp:
        args.tcp = args.udp = True
    if args.tcp:
        threading.Thread(target=tcp_server, args=(args.port,), daemon=True).start()
    if args.udp:
        udp_server(args.port)


if __name__ == "__main__":
    main()
