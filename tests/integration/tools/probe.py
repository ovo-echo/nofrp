#!/usr/bin/env python3
"""Small TCP/UDP/ICMP probe used by the NoFRP integration tests."""
import argparse
import socket
import struct
import sys
import time


def tcp_probe(host, port, payload, timeout=5.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    s.connect((host, port))
    s.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    s.close()
    return time.time() - t0, got


def udp_probe(host, port, payload, timeout=5.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.time()
    s.sendto(payload, (host, port))
    got, src = s.recvfrom(65536)
    s.close()
    if src[0] != host:
        raise RuntimeError(f"response source {src[0]} is not the mapped public IP {host}")
    return time.time() - t0, got


def icmp_echo(host, payload=b"nofrp-icmp", timeout=5.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(timeout)
    ident = 0x4E46
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    csum = 0
    data = hdr + payload
    if len(data) % 2:
        data += b"\x00"
    for i in range(0, len(data), 2):
        csum += (data[i] << 8) + data[i + 1]
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = ~csum & 0xFFFF
    pkt = struct.pack("!BBHHH", 8, 0, csum, ident, 1) + payload
    t0 = time.time()
    s.sendto(pkt, (host, 0))
    while True:
        data, addr = s.recvfrom(65536)
        ihl = (data[0] & 0x0F) * 4
        if data[9] != 1:
            continue
        icmp = data[ihl:]
        if len(icmp) < 8:
            continue
        typ, code, _, rid, rseq = struct.unpack("!BBHHH", icmp[:8])
        if typ == 0 and rid == ident:
            s.close()
            if addr[0] != host:
                raise RuntimeError(
                    f"ICMP reply source {addr[0]} is not the mapped public IP {host}")
            return time.time() - t0, icmp[8:]
    s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["tcp", "udp", "icmp", "udp_closed"])
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=7000)
    ap.add_argument("--payload", default="nofrp-probe")
    ap.add_argument("--size", type=int, default=0)
    ap.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args()
    payload = args.payload.encode()
    if args.size:
        payload = (payload * (args.size // max(1, len(payload)) + 1))[: args.size]
    total = 0.0
    for _ in range(args.repeat):
        if args.mode == "tcp":
            dt, got = tcp_probe(args.host, args.port, payload)
        elif args.mode == "udp":
            dt, got = udp_probe(args.host, args.port, payload)
        elif args.mode == "udp_closed":
            import socket as _s
            us = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
            us.connect((args.host, args.port))
            us.send(b"nofrp-icmp-unreachable")
            us.settimeout(3.0)
            try:
                us.recv(64)
                print("FAIL: expected ICMP port unreachable", file=sys.stderr)
                sys.exit(2)
            except ConnectionRefusedError:
                dt, got = 0.0, b""
            finally:
                us.close()
            print(f"OK icmp-unreachable {args.host}:{args.port}")
            return
        else:
            dt, got = icmp_echo(args.host, payload[:100])
        total += dt
        if got != payload:
            print(f"FAIL: echo mismatch ({len(got)} bytes returned)", file=sys.stderr)
            sys.exit(2)
    print(f"OK {args.mode} {args.host}:{args.port} bytes={len(payload)} "
          f"avg_rtt_ms={total / args.repeat * 1000:.2f}")


if __name__ == "__main__":
    main()
