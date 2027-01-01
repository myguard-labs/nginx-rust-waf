#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Requests that curl cannot send, over a Unix socket. Prints the body, then the status.

live-client.py raw <socket> [--leave] <part>...
    Sends the parts one by one with a pause between them, so that nginx reads them apart.
    A part is text with backslash escapes, or @file. --leave closes the connection after
    the last part without reading, and prints nothing.
live-client.py h2-short <socket> <path> <declared length> <body>
    One HTTP/2 request whose stream ends before the declared length. Waits for nginx to
    answer or to reset the stream, and prints nothing.
"""

import os
import re
import signal
import socket
import struct
import sys
import time

PAUSE = 0.2
TIMEOUT = 10


def connect(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    sock.connect(path)
    return sock


def raw(path, args):
    leave = args[:1] == ["--leave"]
    sock = connect(path)
    for index, part in enumerate(args[1:] if leave else args):
        if index:
            time.sleep(PAUSE)
        if part.startswith("@"):
            with open(part[1:], "rb") as source:
                data = source.read()
        else:
            data = part.encode("latin-1").decode("unicode_escape").encode("latin-1")
        try:
            sock.sendall(data)
        except (BrokenPipeError, ConnectionResetError):
            break  # nginx has answered and closed; the answer is still to be read
    if leave:
        time.sleep(PAUSE)
        sock.close()
        return
    answer = b""
    try:
        while chunk := sock.recv(65536):
            answer += chunk
    except ConnectionResetError:
        pass
    head, _, body = answer.partition(b"\r\n\r\n")
    words = head.split(b" ", 2)
    status = words[1].decode("latin-1") if len(words) > 1 else "000"
    sys.stdout.buffer.write(body + b"\n" + status.encode("latin-1"))


def pipeline(path):
    sock = connect(path)
    sock.sendall(
        b"GET /proxy?q=fixture-deny HTTP/1.1\r\nHost: localhost\r\n\r\n"
        b"GET /proxy?q=hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    answer = b""
    while chunk := sock.recv(65536):
        answer += chunk
        if len(answer) > 65536:
            sys.exit("pipeline response exceeded limit")
    sock.close()
    offset = 0
    for status in (b"403", b"200"):
        end = answer.find(b"\r\n\r\n", offset)
        if end < 0:
            sys.exit("incomplete pipeline headers")
        lines = answer[offset:end].split(b"\r\n")
        if not re.fullmatch(rb"HTTP/1\.1 " + status + rb" [^\r\n]+", lines[0]):
            sys.exit("unexpected pipeline status")
        lengths = []
        for line in lines[1:]:
            name, sep, value = line.partition(b":")
            if not sep:
                sys.exit("invalid pipeline header")
            if name.lower() == b"content-length":
                lengths.append(value.strip())
            if name.lower() == b"transfer-encoding":
                sys.exit("unexpected pipeline transfer encoding")
        if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,5}", lengths[0]):
            sys.exit("invalid pipeline content length")
        start = end + 4
        offset = start + int(lengths[0])
        if offset > len(answer):
            sys.exit("incomplete pipeline body")
        if status == b"200" and answer[start:offset] != b"backend\n":
            sys.exit("unexpected pipeline backend body")
    if offset != len(answer):
        sys.exit("extra pipeline response bytes")
    print("ok")



def reload_in_flight(path, master):
    master = int(master)
    children = f"/proc/{master}/task/{master}/children"
    with open(children, encoding="ascii") as source:
        old = set(source.read().split())
    if not old:
        sys.exit("no worker before reload")
    def worker_fds():
        return sum(len(os.listdir(f"/proc/{pid}/fd")) for pid in old)

    baseline = worker_fds()
    sockets = []
    try:
        for _ in range(8):
            sock = connect(path)
            sockets.append(sock)
            sock.sendall(
                b"POST /proxy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 17\r\n\r\n"
            )
        deadline = time.monotonic() + TIMEOUT
        while worker_fds() < baseline + len(sockets):
            if time.monotonic() >= deadline:
                sys.exit("worker did not accept the in-flight requests")
            time.sleep(0.05)
        os.kill(master, signal.SIGHUP)
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            with open(children, encoding="ascii") as source:
                current = set(source.read().split())
            if current - old:
                break
            time.sleep(0.05)
        else:
            sys.exit("reload did not start a new worker")
        for sock in sockets:
            sock.sendall(b"fixture=body-deny")
        for sock in sockets:
            response = b""
            while chunk := sock.recv(65536):
                response += chunk
                if len(response) > 65536:
                    sys.exit("reload response exceeded limit")
            if not response.startswith(b"HTTP/1.1 403 "):
                sys.exit("in-flight request was not refused after reload")
    finally:
        for sock in sockets:
            sock.close()
    print("ok")


def frame(kind, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value):
    # HPACK, a literal field without indexing, with a new name and no Huffman code.
    assert len(name) < 127 and len(value) < 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def h2_short(path, target, length, body):
    fields = [
        (b":method", b"POST"),
        (b":scheme", b"http"),
        (b":path", target.encode()),
        (b":authority", b"localhost"),
        (b"content-type", b"application/x-www-form-urlencoded"),
        (b"content-length", length.encode()),
    ]
    sock = connect(path)
    sock.sendall(
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        + frame(4, 0, 0, b"")  # SETTINGS
        + frame(1, 4, 1, b"".join(literal(n, v) for n, v in fields))  # HEADERS, END_HEADERS
    )
    time.sleep(PAUSE)
    sock.sendall(frame(0, 1, 1, body.encode()))  # DATA, END_STREAM
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
        while len(data) >= 9:
            size = int.from_bytes(data[:3], "big")
            if len(data) < 9 + size:
                break
            kind, stream = data[3], int.from_bytes(data[5:9], "big") & 0x7FFFFFFF
            data = data[9 + size :]
            # HEADERS or RST_STREAM of our stream, or GOAWAY: nginx is done with it.
            if (stream == 1 and kind in (1, 3)) or kind == 7:
                sock.close()
                return
    sock.close()


if __name__ == "__main__":
    command, socket_path, *rest = sys.argv[1:]
    if command == "raw":
        raw(socket_path, rest)
    elif command == "pipeline":
        pipeline(socket_path)
    elif command == "reload":
        reload_in_flight(socket_path, *rest)
    elif command == "h2-short":
        h2_short(socket_path, *rest)
    else:
        sys.exit(f"unknown command {command}")
