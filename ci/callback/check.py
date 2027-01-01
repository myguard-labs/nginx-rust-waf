# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Check async content completion after an nginx request-body error page."""

import asyncio
import signal
import sys
import tempfile
from pathlib import Path

TIMEOUT = 10
LIMIT = 64
MARKER = b"fixture=callback"
CONTINUE = b"HTTP/1.1 100 Continue\r\n\r\n"
BODY = b"destination-complete\n"
SUSPEND = "callback destination suspend"
COMPLETE = "callback destination complete"
CLEANUP = "callback destination cleanup"
TOO_LARGE = "client intended to send too large chunked body"
MATCH = 'waf: rule matched [id "701"]'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def config(root, module, destination, redirect):
    page = {"uri": "/destination", "named": "@destination"}.get(redirect)
    error_page = f"error_page 413 = {page};" if page else ""
    target = ""
    if page:
        location = f"= {page}" if redirect == "uri" else page
        target = f"""
            location {location} {{
                client_max_body_size 0;
                waf off;
                callback_destination;
            }}
        """
    return f"""
        load_module "{module}";
        load_module "{destination}";
        daemon off;
        master_process off;
        pid nginx.pid;
        error_log error.log notice;
        events {{}}
        http {{
            client_body_temp_path client_body;
            proxy_temp_path proxy;
            fastcgi_temp_path fastcgi;
            uwsgi_temp_path uwsgi;
            scgi_temp_path scgi;
            access_log off;
            server {{
                listen unix:{root}/http.sock;
                client_body_timeout 5s;
                client_max_body_size {LIMIT};
                waf on;
                waf_rules_file rules.conf;
                {error_page}
                location = /start {{
                    callback_destination;
                }}
                {target}
            }}
        }}
    """


def snapshot(path):
    if not path.exists():
        return ""
    # Only complete lines count as observations.
    return path.read_text(errors="replace").rpartition("\n")[0]


async def wait_log(proc, path, marker):
    async with asyncio.timeout(TIMEOUT):
        while True:
            log = snapshot(path)
            require(proc.returncode is None, f"nginx exited before {marker}: {proc.returncode}")
            if marker in log:
                return log
            await asyncio.sleep(0.01)


async def finish_after_cleanup(proc, path):
    await wait_log(proc, path, CLEANUP)
    for _ in range(2):
        proc.send_signal(signal.SIGQUIT)
        try:
            async with asyncio.timeout(TIMEOUT):
                status = await proc.wait()
        except TimeoutError:
            if proc.returncode is None:
                continue
            status = proc.returncode
        require(status == 0, f"nginx shutdown status {status}")
        return
    raise TimeoutError("nginx did not exit after cleanup")


def verify(response, log, *, redirect=None, match=True):
    require("callback destination reentered" not in log, "destination handler reentered")
    require("waf: not inspected:" not in log, "obsolete WAF callback resumed")
    require(log.count(MATCH) == int(match), "body inspection count differs")
    for marker in (SUSPEND, COMPLETE, CLEANUP):
        require(log.count(marker) == 1, f"expected one {marker}")
    if match:
        require(log.index(MATCH) < log.index(SUSPEND),
                "body inspection occurred after destination started")
    method = "GET" if redirect == "uri" else "POST"
    suspend_record = log.partition(SUSPEND)[2].partition("\n")[0]
    require(suspend_record.partition(",")[0] == f" method={method}", "destination method differs")
    if redirect:
        require(log.count(TOO_LARGE) == 1, "expected one nginx body limit rejection")
        require(log.index(TOO_LARGE) < log.index(SUSPEND), "destination started before rejection")
    else:
        require(TOO_LARGE not in log, "ordinary body exceeded limit")
    require(log.index(SUSPEND) < log.index(COMPLETE) < log.index(CLEANUP),
            "destination lifecycle order differs")
    head, sep, body = response.partition(b"\r\n\r\n")
    require(sep and head.split(b"\r\n", 1)[0].split()[:2] == [b"HTTP/1.1", b"200"],
            "destination did not return HTTP 200")
    require(body == BODY, "destination response body differs")
    fields = [line.partition(b":") for line in head.split(b"\r\n")[1:]]
    lengths = [
        value.strip(b" \t")
        for name, _, value in fields
        if name.lower() == b"content-length"
    ]
    require(lengths == [str(len(body)).encode()], "destination content length differs")


async def connect(proc, path):
    async with asyncio.timeout(TIMEOUT):
        while True:
            require(proc.returncode is None, f"nginx exited at startup: {proc.returncode}")
            try:
                return await asyncio.open_unix_connection(path)
            except (FileNotFoundError, ConnectionRefusedError):
                await asyncio.sleep(0.01)


async def exchange(proc, root, body, redirect):
    reader, writer = await connect(proc, root / "http.sock")
    try:
        async with asyncio.timeout(TIMEOUT):
            writer.write(
                b"POST /start HTTP/1.1\r\nHost: fixture\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n"
                b"Connection: close\r\n\r\n"
            )
            await writer.drain()
            require(await reader.readuntil(b"\r\n\r\n") == CONTINUE, "expected 100 Continue")
            size = f"{len(body):x}\r\n".encode()
            if redirect:
                writer.write(size + body[:4])
                await writer.drain()
                log = await wait_log(proc, root / "error.log", SUSPEND)
                require(TOO_LARGE in log, "nginx limit did not dispatch the error page")
                writer.write(body[4:] + b"\r\n0\r\n\r\n")
            else:
                writer.write(size + body + b"\r\n0\r\n\r\n")
            await writer.drain()
            writer.write_eof()
            response = bytearray()
            while part := await reader.read(4096):
                response += part
                require(len(response) <= 4096, "destination response exceeded fixture bound")
            return bytes(response)
    finally:
        writer.close()
        await writer.wait_closed()


# Separate binaries and case inputs keep each live case explicit at the call site.
async def run_case(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    nginx, module, destination, name, body, redirect=None, match=True
):
    # A short path avoids the Unix-domain socket path limit; the directory is private.
    with tempfile.TemporaryDirectory(prefix="waf-callback-", dir="/tmp") as temp:  # nosec B108
        root = Path(temp)
        path = root / "error.log"
        (root / "nginx.conf").write_text(config(root, module, destination, redirect))
        (root / "rules.conf").write_text(
            'SecRule ARGS:fixture "@streq callback" "id:701,phase:2,pass,log"\n'
        )
        with (root / "stderr").open("w") as stderr:
            proc = await asyncio.create_subprocess_exec(
                nginx, "-p", root, "-c", "nginx.conf", "-e", path, stderr=stderr
            )
            response = b""
            try:
                response = await exchange(proc, root, body, redirect)
                # Retain the specific WAF failure even if nginx cannot finish the request.
                log = snapshot(path)
                require("waf: not inspected:" not in log, "obsolete WAF callback resumed")
                await finish_after_cleanup(proc, path)
                verify(response, snapshot(path), redirect=redirect, match=match)
            except (OSError, EOFError, ValueError, TimeoutError) as error:
                raise ValueError(
                    f"{name}: {type(error).__name__}: {error}\n"
                    f"response: {response[:512]!r}\n{snapshot(path)}\n"
                    f"{(root / 'stderr').read_text(errors='replace')}"
                ) from error
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
    print(f"PASS {name}", flush=True)


async def main(nginx, module, destination):
    at_limit = MARKER + b"&pad=" + b"x" * (LIMIT - len(MARKER) - len(b"&pad="))
    failures = []
    for name, body, redirect, match in (
        ("ordinary body", b"fixture=ordinary", None, False),
        ("phase 2 body", MARKER, None, True),
        ("body at limit", at_limit, None, True),
        ("URI error page", at_limit + b"x", "uri", False),
        ("named error page", at_limit + b"x", "named", False),
    ):
        try:
            await run_case(nginx, module, destination, name, body, redirect, match)
        except ValueError as error:
            failures.append(str(error))
    if failures:
        sys.exit("\n\n".join(failures))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: check.py <nginx> <module.so> <destination.so>")
    asyncio.run(main(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:])))
