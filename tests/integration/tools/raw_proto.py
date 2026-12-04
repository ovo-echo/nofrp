#!/usr/bin/env python3
"""Raw IPv4 protocol 253 test helper (proves non-TCP/UDP forwarding).

  raw_proto.py sink              run inside the business namespace
  raw_proto.py send HOST PAYLOAD run inside the visitor namespace
"""
import socket
import struct
import sys
import time


def parse(pkt):
    ihl = (pkt[0] & 0x0F) * 4
    src = socket.inet_ntoa(pkt[12:16])
    return src, pkt[ihl:]


def sink():
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 253)
    s.bind(("0.0.0.0", 0))
    print("raw253 sink ready", flush=True)
    while True:
        pkt, addr = s.recvfrom(65536)
        src, payload = parse(pkt)
        print(f"raw253 recv src={src} len={len(payload)}", flush=True)
        s.sendto(b"reply:" + payload, (src, 0))


def send(host, payload):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 253)
    s.settimeout(5.0)
    s.sendto(payload.encode(), (host, 0))
    deadline = time.time() + 5
    while time.time() < deadline:
        pkt, addr = s.recvfrom(65536)
        src, data = parse(pkt)
        if data == b"reply:" + payload.encode():
            print(f"OK raw253 {host} reply_from={src}")
            return
    print("FAIL: no raw253 reply", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    if sys.argv[1] == "sink":
        sink()
    else:
        send(sys.argv[2], sys.argv[3])
