#!/usr/bin/env python3
"""Independent NoFRP protocol client used for negative integration tests.

Implements the v1 handshake from docs/protocol.md so the wire format and the
server's authentication / validation paths are exercised by a second
implementation.

Modes:
  badauth   valid knock + TLS, HELLO, AUTH with a corrupted HMAC -> AUTH_FAIL
  badmagic  valid knock + TLS, then a frame with an invalid magic -> close
  oversize  valid knock + TLS, then a frame claiming an oversized payload -> close
  spoof     full authentication, then an IPv4 frame with a foreign source address
"""
import argparse
import hashlib
import hmac
import os
import socket
import ssl
import struct
import sys
import time

MAGIC = 0x4E4F4652
VERSION = 1
T_HELLO, T_CHALLENGE, T_AUTH, T_AUTH_OK, T_AUTH_FAIL = 1, 2, 3, 4, 5
T_IPV4, T_PING, T_PONG = 6, 7, 8


def log(msg, **kw):
    print(msg, flush=True, **kw)


def recv_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data


def recv_frame(s, timeout=5.0):
    s.settimeout(timeout)
    hdr = recv_exact(s, 24)
    magic, ver, typ, flags, rsvd, length, rsvd2, seq, sess = struct.unpack(
        "!IBBBBHH IQ", hdr)
    if magic != MAGIC or ver != VERSION:
        raise ValueError(f"bad frame magic/version: {magic:08x}/{ver}")
    payload = recv_exact(s, length) if length else b""
    return typ, sess, seq, payload


def send_frame(s, typ, session=0, seq=0, payload=b""):
    hdr = struct.pack("!IBBBBHH IQ", MAGIC, VERSION, typ, 0, 0, len(payload),
                      0, seq, session)
    s.sendall(hdr + payload)


def knock(host, port, client_id, token, timeout=1.0):
    body = struct.pack("!IQQ", client_id, int(time.time() * 1000), int.from_bytes(
        os.urandom(8), "big"))
    mac = hmac.new(token, b"NOFRP-KNOCK-v1" + body, hashlib.sha256).digest()[:16]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    try:
        u.sendto(body + mac, (host, port))
        try:
            data, _ = u.recvfrom(64)
            if len(data) == 16:
                log("knock acknowledged")
        except socket.timeout:
            pass
    finally:
        u.close()


def connect_tls(host, port, fingerprint):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=5.0)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s = ctx.wrap_socket(raw, server_hostname=host)
    der = s.getpeercert(binary_form=True)
    got = hashlib.sha256(der).hexdigest()
    if fingerprint and got.lower() != fingerprint.lower().replace(":", ""):
        raise ValueError(f"certificate fingerprint mismatch: {got}")
    log(f"TLS established: {s.version()} {s.cipher()[0]}")
    return s


def hello(client_id, mtu):
    return struct.pack("!IHHHH", client_id, VERSION, VERSION, mtu, 0) + os.urandom(16)


def auth_hmac(client_id, session, challenge, token):
    msg = b"NOFRP-AUTH-v1" + struct.pack("!I", client_id) + struct.pack("!Q", session) + challenge
    return hmac.new(token, msg, hashlib.sha256).digest()


def authenticate(s, client_id, token, mtu=1400):
    send_frame(s, T_HELLO, payload=hello(client_id, mtu))
    typ, sess, _, payload = recv_frame(s)
    if typ != T_CHALLENGE or len(payload) != 40:
        raise ValueError(f"expected CHALLENGE, got type {typ} len {len(payload)}")
    challenge = payload[8:40]
    mac = auth_hmac(client_id, sess, challenge, token)
    send_frame(s, T_AUTH, session=sess, payload=struct.pack("!I", client_id) + mac)
    typ, sess2, _, payload = recv_frame(s)
    if typ != T_AUTH_OK:
        raise ValueError(f"expected AUTH_OK, got type {typ}")
    log(f"authenticated, session {sess2:016x}")
    return sess2


def ipv4_packet(src, dst, payload=b"nofrp"):
    ihl = 5
    total = ihl * 4 + 8 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 253, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    csum = 0
    for i in range(0, len(hdr), 2):
        csum += (hdr[i] << 8) + hdr[i + 1]
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = (~csum) & 0xFFFF
    hdr = hdr[:10] + struct.pack("!H", csum) + hdr[12:]
    # protocol 253 generic payload
    return hdr + struct.pack("!HH", 0x4E46, 0) + b"\x00\x00\x00\x00" + payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["badauth", "badmagic", "oversize", "spoof"])
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=7000)
    ap.add_argument("--client-id", type=int, default=1)
    ap.add_argument("--token", required=True, help="64 hex characters")
    ap.add_argument("--fingerprint", default="")
    ap.add_argument("--public-ip", default="")
    args = ap.parse_args()
    token = bytes.fromhex(args.token)
    public_ip = args.public_ip or args.host

    knock(args.host, args.port, args.client_id, token)
    time.sleep(0.08)
    s = connect_tls(args.host, args.port, args.fingerprint)

    def expect_close(what):
        s.settimeout(3.0)
        try:
            while True:
                data = s.recv(4096)
                if not data:
                    log(f"OK server closed the connection after {what}")
                    return 0
        except ConnectionResetError:
            log(f"OK server reset the connection after {what}")
            return 0
        except socket.timeout:
            log(f"FAIL server kept the connection open after {what}", file=sys.stderr)
            return 2

    if args.mode == "badmagic":
        bad = struct.pack("!IBBBBHH IQ", 0xDEADBEEF, VERSION, T_PING, 0, 0, 0, 0, 0, 0)
        s.sendall(bad)
        return expect_close("an invalid magic")

    if args.mode == "oversize":
        hdr = struct.pack("!IBBBBHH IQ", MAGIC, VERSION, T_IPV4, 0, 0, 5000, 0, 0, 0)
        s.sendall(hdr)
        return expect_close("an oversized frame")

    if args.mode == "badauth":
        send_frame(s, T_HELLO, payload=hello(args.client_id, 1400))
        typ, sess, _, payload = recv_frame(s)
        if typ != T_CHALLENGE:
            log(f"FAIL expected CHALLENGE, got {typ}", file=sys.stderr)
            return 2
        bad = bytearray(auth_hmac(args.client_id, sess, payload[8:40], token))
        bad[0] ^= 0xFF
        send_frame(s, T_AUTH, session=sess,
                   payload=struct.pack("!I", args.client_id) + bytes(bad))
        typ, _, _, _ = recv_frame(s)
        if typ == T_AUTH_FAIL:
            log("OK server rejected a bad authentication HMAC")
            return 0
        log(f"FAIL expected AUTH_FAIL, got {typ}", file=sys.stderr)
        return 2

    # spoof: authenticate, then inject a frame with a foreign source address
    sess = authenticate(s, args.client_id, token)
    send_frame(s, T_IPV4, session=sess,
               payload=ipv4_packet("8.8.8.8", "198.51.100.100"))
    send_frame(s, T_PING, session=sess,
               payload=struct.pack("!QQ", int(time.time() * 1000), 0x1234))
    typ, _, _, _ = recv_frame(s)
    if typ == T_PONG:
        log("OK spoofed source frame did not kill the session")
    else:
        log(f"FAIL session did not survive the spoofed frame (type {typ})",
            file=sys.stderr)
        return 2
    # send a legitimate P frame so the test can also confirm forwarding stays intact
    send_frame(s, T_IPV4, session=sess, payload=ipv4_packet(public_ip, "198.51.100.100"))
    s.close()
    log("OK spoof test finished")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"proto_client error: {exc}", file=sys.stderr)
        sys.exit(2)
