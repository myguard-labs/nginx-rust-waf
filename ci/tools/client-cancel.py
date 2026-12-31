#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""An HTTP/2 stream that is cancelled while its body is still to come, over a Unix socket.

client-cancel.py <socket>
    Stream 1 is a POST with a part of its body, then RST_STREAM(CANCEL). Stream 3 is a GET
    on the same connection. Prints "ok" when stream 3 completes with 200 and the expected body.
"""

import socket
import struct
import sys
import time

PAUSE = 0.2
TIMEOUT = 10


def frame(kind, flags, stream, payload=b""):
    return (
        struct.pack(">I", len(payload))[1:]
        + bytes([kind, flags])
        + struct.pack(">I", stream)
        + payload
    )


def literal(name, value):
    # HPACK, a literal field without indexing, with a new name and no Huffman code.
    assert len(name) < 127 and len(value) < 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def request(method, path, extra=()):
    fields = [
        (b":method", method),
        (b":scheme", b"http"),
        (b":path", path),
        (b":authority", b"localhost"),
    ]
    return b"".join(literal(n, v) for n, v in fields + list(extra))


def main(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    sock.connect(path)
    post = request(
        b"POST",
        b"/",
        [(b"content-type", b"application/x-www-form-urlencoded"), (b"content-length", b"100")],
    )
    sock.sendall(
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        + frame(4, 0, 0)  # SETTINGS
        + frame(1, 4, 1, post)  # HEADERS, END_HEADERS
        + frame(0, 0, 1, b"a=hello")  # DATA, the stream goes on
    )
    # nginx now waits for the rest of the body.
    time.sleep(PAUSE)
    sock.sendall(
        frame(3, 0, 1, struct.pack(">I", 8))  # RST_STREAM, CANCEL
        + frame(1, 5, 3, request(b"GET", b"/"))  # HEADERS, END_HEADERS | END_STREAM
    )
    verify_response(sock)
    sock.close()
    print("ok")


def read_exact(sock, size):
    data = b""
    while len(data) < size:
        try:
            chunk = sock.recv(size - len(data))
        except TimeoutError:
            sys.exit("timed out before stream 3 completed")
        if not chunk:
            sys.exit("the connection ended before stream 3 was answered")
        data += chunk
    return data


def read_frame(sock):
    header = read_exact(sock, 9)
    size = int.from_bytes(header[:3], "big")
    stream = int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
    return header[3], header[4], stream, read_exact(sock, size)


def verify_response(sock):
    body = b""
    headers_seen = False
    while True:
        kind, flags, stream, payload = read_frame(sock)
        if kind == 7:
            sys.exit("nginx closed the connection (GOAWAY)")
        if stream != 3:
            continue
        if kind == 3:
            sys.exit("stream 3 was reset before completion")
        if kind == 1:
            # 0x88 is ":status: 200" of the static table of HPACK.
            if headers_seen or not (flags & 4) or payload[:1] != b"\x88":
                sys.exit("stream 3 did not receive complete 200 headers")
            headers_seen = True
        elif kind == 0:
            if not headers_seen or flags & 8:
                sys.exit("stream 3 received unexpected DATA")
            body += payload
            if len(body) > len(b"served\n"):
                sys.exit("stream 3 body was too long")
        else:
            continue
        if flags & 1:
            if not headers_seen or body != b"served\n":
                sys.exit("stream 3 completed without the expected body")
            return


def refusal(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    sock.connect(path)
    sock.sendall(
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        + frame(4, 0, 0)
        + frame(1, 5, 1, request(b"GET", b"/proxy?q=fixture-deny"))
        + frame(1, 5, 3, request(b"GET", b"/proxy?q=hello"))
    )
    headers = set()
    finished = set()
    body = b""
    while finished != {1, 3}:
        kind, flags, stream, payload = read_frame(sock)
        if kind == 7 or (kind == 3 and stream in (1, 3)):
            sys.exit("HTTP/2 connection or stream closed early")
        if stream not in (1, 3):
            continue
        if stream in finished and kind in (0, 1):
            sys.exit(f"frame after stream {stream} ended")
        if kind == 1:
            # nginx may first set the dynamic table size to zero.
            if payload.startswith(b"\x20"):
                payload = payload[1:]
            status = b"\x48\x03403" if stream == 1 else b"\x88"
            if stream in headers or not flags & 4 or not payload.startswith(status):
                sys.exit(f"unexpected headers on stream {stream}")
            headers.add(stream)
        elif kind == 0:
            if stream not in headers or flags & 8:
                sys.exit(f"unexpected DATA on stream {stream}")
            if stream == 3:
                body += payload
                if len(body) > len(b"backend\n"):
                    sys.exit("passing stream body too long")
        else:
            continue
        if flags & 1:
            if stream == 3 and body != b"backend\n":
                sys.exit("passing stream ended without the expected body")
            finished.add(stream)
    sock.close()
    if headers != {1, 3} or body != b"backend\n":
        sys.exit("HTTP/2 streams did not both complete")
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:2] == ["refusal"]:
        refusal(sys.argv[2])
    else:
        main(sys.argv[1])
