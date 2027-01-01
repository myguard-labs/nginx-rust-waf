#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Positive, boundary and invalid protocol controls for the recording oracle."""

import asyncio
import contextlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from recorders import LIMIT, Recorder, fcgi_record, fcgi_request, http_request, params

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "callback"))
# The callback fixture is a sibling directory, added to sys.path above.
from check import (  # pylint: disable=wrong-import-position
    BODY,
    CLEANUP,
    COMPLETE,
    MATCH,
    SUSPEND,
    TOO_LARGE,
    config,
    finish_after_cleanup,
    verify,
)


def reader(data):
    stream = asyncio.StreamReader(limit=LIMIT)
    stream.feed_data(data)
    stream.feed_eof()
    return stream


def pair(key, value):
    def length(n):
        return bytes([n]) if n < 128 else struct.pack("!I", n | 0x80000000)

    return length(len(key)) + length(len(value)) + key + value


def wire(values=b"", body=b""):
    return (
        fcgi_record(1, b"\0\1\0" + bytes(5))
        + (fcgi_record(4, values) if values else b"")
        + fcgi_record(4, b"")
        + (fcgi_record(5, body) if body else b"")
        + fcgi_record(5, b"")
    )


class Params(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(params(b""), {})

    def test_short_and_long_lengths(self):
        value = b"v" * 128
        self.assertEqual(params(pair(b"name", value)), {b"name": value})

    def test_invalid(self):
        for data, message in [
            (b"\x80", "truncated PARAMS long length"),
            (b"\x01", "truncated PARAMS length"),
            (b"\x01\x01k", "truncated PARAMS value"),
            (b"\x00\x00", "field bound"),
            (pair(b"k", b"v") * 2, "duplicate PARAMS"),
            (b"A" * (LIMIT + 1), "PARAMS exceed bound"),
        ]:
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValueError, message),
            ):
                params(data)

    def test_record_bound(self):
        self.assertEqual(len(fcgi_record(5, b"A" * LIMIT)), LIMIT + 8)
        with self.assertRaisesRegex(ValueError, "record exceeds bound"):
            fcgi_record(5, b"A" * (LIMIT + 1))


class Attribution(unittest.TestCase):
    response = (
        b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(BODY)).encode() + b"\r\n\r\n" + BODY
    )
    lifecycle = f"{SUSPEND} method=GET\n{COMPLETE}\n{CLEANUP}"
    redirected = f"{TOO_LARGE}\n{lifecycle}"

    def test_uri_and_named_destinations_have_distinct_methods(self):
        for redirect, method, page in (
            ("uri", "GET", "/destination"),
            ("named", "POST", "@destination"),
        ):
            with self.subTest(redirect=redirect):
                cfg = config(Path("/fixture"), "waf.so", "destination.so", redirect)
                self.assertIn(f"error_page 413 = {page};", cfg)
                log = self.redirected.replace("method=GET", f"method={method}")
                verify(self.response, log, redirect=redirect, match=False)
                verify(
                    self.response,
                    log.replace(f"method={method}", f"method={method}, client: test"),
                    redirect=redirect,
                    match=False,
                )
                for wrong_method in ("PUT", method + "-EXTRA"):
                    with (
                        self.subTest(wrong_method=wrong_method),
                        self.assertRaisesRegex(ValueError, "destination method differs"),
                    ):
                        verify(
                            self.response,
                            log.replace(f"method={method}", f"method={wrong_method}"),
                            redirect=redirect,
                            match=False,
                        )

    def test_stale_inspection_and_unattributed_body_matches_are_rejected(self):
        for line, error in (
            ("waf: not inspected: its state is gone", "obsolete WAF callback resumed"),
            (MATCH, "body inspection count differs"),
        ):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, error):
                verify(self.response, f"{self.redirected}\n{line}", redirect="uri", match=False)
        ordinary = self.lifecycle.replace("method=GET", "method=POST")
        verify(self.response, f"{MATCH}\n{ordinary}")
        with self.assertRaisesRegex(ValueError, "inspection occurred after destination"):
            verify(self.response, f"{ordinary}\n{MATCH}")

    def test_missing_repeated_or_premature_destination_events_are_rejected(self):
        for marker in (TOO_LARGE, SUSPEND, COMPLETE, CLEANUP):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(ValueError, "expected one"):
                    verify(self.response, self.redirected.replace(marker, ""),
                           redirect="uri", match=False)
                with self.assertRaisesRegex(ValueError, "expected one"):
                    verify(self.response, f"{self.redirected}\n{marker}",
                           redirect="uri", match=False)
        with self.assertRaisesRegex(ValueError, "started before rejection"):
            verify(self.response, f"{self.lifecycle}\n{TOO_LARGE}", redirect="uri", match=False)
        with self.assertRaisesRegex(ValueError, "destination response body differs"):
            verify(self.response + BODY, self.redirected, redirect="uri", match=False)

    def test_destination_declares_exact_body_length(self):
        log = f"{MATCH}\n{self.lifecycle}".replace("method=GET", "method=POST")
        for field in (b"", b"Content-Length: " + str(len(BODY) + 1).encode() + b"\r\n"):
            response = b"HTTP/1.1 200 OK\r\n" + field + b"\r\n" + BODY
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, "destination content length differs"),
            ):
                verify(response, log)


class Protocols(unittest.IsolatedAsyncioTestCase):
    async def test_shutdown_waits_for_complete_cleanup_record(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "error.log"
            proc = SimpleNamespace(
                pid=424242,
                returncode=None,
                send_signal=Mock(),
                wait=AsyncMock(return_value=0),
            )
            task = asyncio.create_task(finish_after_cleanup(proc, path))
            sleeps = 0

            async def advance_poll(_delay):
                nonlocal sleeps
                sleeps += 1
                if sleeps == 1:
                    path.write_bytes(CLEANUP.encode())
                elif sleeps == 2:
                    proc.send_signal.assert_not_called()
                    path.write_bytes((CLEANUP + "\n").encode())
                else:
                    self.fail("cleanup poll continued after complete marker")

            try:
                with patch("check.asyncio.sleep", new=advance_poll):
                    await task
                self.assertEqual(sleeps, 2)
                proc.send_signal.assert_called_once()
                proc.wait.assert_awaited_once()
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_shutdown_repeats_a_missed_signal(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "error.log"
            path.write_bytes((CLEANUP + "\n").encode())
            for exits, error in (
                ([TimeoutError, 0], None),
                ([TimeoutError, 1], ValueError),
            ):
                proc = SimpleNamespace(
                    pid=424244,
                    returncode=None,
                    send_signal=Mock(),
                    wait=AsyncMock(side_effect=exits),
                )
                with self.assertRaises(error) if error else contextlib.nullcontext():
                    await finish_after_cleanup(proc, path)
                self.assertEqual(proc.send_signal.call_count, 2)

    async def test_shutdown_sends_nothing_to_a_server_that_just_left(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "error.log"
            path.write_bytes((CLEANUP + "\n").encode())
            proc = SimpleNamespace(pid=424246, returncode=None, send_signal=Mock())

            async def wait():
                if proc.returncode is None:
                    proc.returncode = 0
                    raise TimeoutError
                return proc.returncode

            proc.wait = wait
            await finish_after_cleanup(proc, path)
            proc.send_signal.assert_called_once()

    async def test_shutdown_gives_up_on_a_stuck_server(self):
        async def stuck():
            await asyncio.sleep(60)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "error.log"
            path.write_bytes((CLEANUP + "\n").encode())
            proc = SimpleNamespace(
                pid=424245, returncode=None, send_signal=Mock(), wait=stuck
            )
            timeout = asyncio.timeout
            with (
                patch("check.asyncio.timeout", side_effect=lambda _: timeout(0.05)),
                self.assertRaises(TimeoutError),
            ):
                await finish_after_cleanup(proc, path)

    async def test_cleanup_wait_fails_on_exit_or_incomplete_deadline(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "error.log"
            proc = SimpleNamespace(
                pid=424243, returncode=1, send_signal=Mock(), wait=AsyncMock()
            )
            with self.assertRaisesRegex(ValueError, f"exited before {CLEANUP}: 1"):
                await finish_after_cleanup(proc, path)
            proc.returncode = None
            path.write_bytes(CLEANUP.encode())
            timeout = asyncio.timeout
            with (
                patch("check.asyncio.timeout", side_effect=lambda _: timeout(0.01)),
                self.assertRaises(TimeoutError),
            ):
                await finish_after_cleanup(proc, path)
            proc.send_signal.assert_not_called()

    async def test_http_complete_bytes(self):
        data = b"POST /raw?x=%41 HTTP/1.1\r\nContent-Length: 7\r\n\r\nA%00z+!"
        got = await http_request(reader(data))
        self.assertEqual(got["wire"], data)
        self.assertEqual(got["body"], b"A%00z+!")
        self.assertEqual(got["target"], b"/raw?x=%41")

    async def test_http_empty(self):
        for version in (b"HTTP/1.0", b"HTTP/1.1"):
            with self.subTest(version=version):
                got = await http_request(reader(b"GET / " + version + b"\r\n\r\n"))
                self.assertEqual(got["body"], b"")

    async def test_http_invalid(self):
        for data, error, message in [
            (
                b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\na",
                asyncio.IncompleteReadError,
                "bytes read",
            ),
            (
                b"GET / HTTP/1.1\r\nX: a\r\nX: b\r\n\r\n",
                ValueError,
                "duplicate HTTP header",
            ),
            (
                b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                ValueError,
                "unsupported transfer",
            ),
            (
                b"GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                ValueError,
                "invalid content length",
            ),
            (
                b"GET / HTTP/1.1\r\nContent-Length: 16385\r\n\r\n",
                ValueError,
                "read bound",
            ),
            (b"broken\r\n\r\n", ValueError, "invalid HTTP request line"),
            (b"GET  HTTP/1.1\r\n\r\n", ValueError, "invalid HTTP request line"),
            (b" / HTTP/1.1\r\n\r\n", ValueError, "invalid HTTP request line"),
            (b"GET / \r\n\r\n", ValueError, "invalid HTTP request line"),
            (b"GET / INVALID\r\n\r\n", ValueError, "invalid HTTP request line"),
            (b"BAD/METHOD / HTTP/1.1\r\n\r\n", ValueError, "invalid HTTP request line"),
            (b"GET /bad\tpath HTTP/1.1\r\n\r\n", ValueError, "invalid HTTP request line"),
            (b"GET / HTTP/1.1\r\nbroken\r\n\r\n", ValueError, "invalid HTTP header"),
            (b"GET / HTTP/1.1\r\n: value\r\n\r\n", ValueError, "invalid HTTP header"),
            (
                b"GET / HTTP/1.1\r\nBad Name: value\r\n\r\n",
                ValueError,
                "invalid HTTP header",
            ),
            (
                b"GET / HTTP/1.1\r\nX-Note: \vvalue\r\n\r\n",
                ValueError,
                "invalid HTTP header value",
            ),
        ]:
            with self.subTest(message=message), self.assertRaisesRegex(error, message):
                await http_request(reader(data))

    async def test_http_checks_total_size_before_reading_body(self):
        prefix = b"POST / HTTP/1.1\r\nX-Fixture_2: \tvalue\t\r\nContent-Length: "
        suffix = b"\r\n\r\n"
        body = b"x" * (LIMIT - len(prefix) - len(str(LIMIT)) - len(suffix))
        head = prefix + str(len(body)).encode() + suffix
        self.assertEqual(len(head + body), LIMIT)
        got = await http_request(reader(head + body))
        self.assertEqual(got["body"], body)

        oversized_head = prefix + str(len(body) + 1).encode() + suffix
        stream = SimpleNamespace(
            readuntil=AsyncMock(return_value=oversized_head),
            readexactly=AsyncMock(side_effect=AssertionError("oversized body was read")),
        )
        with self.assertRaisesRegex(ValueError, "HTTP request exceeds bound"):
            await http_request(stream)
        stream.readexactly.assert_not_awaited()

    async def test_http_normalizes_padded_length_before_conversion(self):
        prefix = b"POST / HTTP/1.1\r\nContent-Length: "
        for padded, digits, body in ((b"000", b"0", b""), (b"0001", b"1", b"x")):
            with (
                self.subTest(padded=padded),
                patch("recorders.int", wraps=int, create=True) as parse,
            ):
                got = await http_request(reader(prefix + padded + b"\r\n\r\n" + body))
                self.assertEqual(got["body"], body)
                parse.assert_called_once_with(digits)

    async def test_fcgi_complete_fragmented_params(self):
        values = pair(b"SCRIPT_FILENAME", b"/inert")
        data = (
            fcgi_record(1, b"\0\1\0" + bytes(5))
            + b"".join(fcgi_record(4, bytes([c])) for c in values)
            + fcgi_record(4, b"")
            + fcgi_record(5, b"a%00z+!")
            + fcgi_record(5, b"")
        )
        got = await fcgi_request(reader(data))
        self.assertEqual(got["wire"], data)
        self.assertEqual(got["params"], {b"SCRIPT_FILENAME": b"/inert"})
        self.assertEqual(got["body"], b"a%00z+!")

    async def test_fcgi_empty(self):
        got = await fcgi_request(reader(wire()))
        self.assertEqual(got["body"], b"")
        self.assertEqual(got["params"], {})

    async def test_fcgi_invalid(self):
        for data, error, message in [
            (wire()[:-1], asyncio.IncompleteReadError, "bytes read"),
            (
                fcgi_record(1, b"\0\1\0" + bytes(5), ident=2),
                ValueError,
                "invalid FastCGI header",
            ),
            (fcgi_record(4, b""), ValueError, "invalid PARAMS order"),
            (fcgi_record(5, b""), ValueError, "STDIN before PARAMS"),
            (fcgi_record(1, b""), ValueError, "invalid BEGIN"),
            (fcgi_record(1, bytes(8)), ValueError, "unsupported FastCGI role"),
            (fcgi_record(2, b""), ValueError, "unsupported FastCGI record"),
            (
                fcgi_record(1, b"\0\1\0" + bytes(5)) + fcgi_record(4, b"a") * 128,
                ValueError,
                "record count exceeds",
            ),
            (
                fcgi_record(1, b"\0\1\0" + bytes(5)) + fcgi_record(4, b"a" * LIMIT),
                ValueError,
                "request exceeds bound",
            ),
        ]:
            with self.subTest(message=message), self.assertRaisesRegex(error, message):
                await fcgi_request(reader(data))

    async def test_raw_direct_http_recorder(self):
        recorder = Recorder("http")
        port = await recorder.start()
        try:
            stream, writer = await asyncio.open_connection("127.0.0.1", port)
            data = b"POST /direct HTTP/1.1\r\nContent-Length: 3\r\n\r\nx+y"
            writer.write(data)
            await writer.drain()
            response = await stream.read()
            writer.close()
            await writer.wait_closed()
            await recorder.stop()
            self.assertEqual(len(recorder.receipts), 1)
            self.assertEqual(recorder.receipts[0]["wire"], data)
            self.assertTrue(recorder.receipts[0]["closed"])
            self.assertIn(b"inert-marker", response)
            self.assertEqual(recorder.errors, [])
        finally:
            await recorder.stop()

    async def test_failed_exchange_does_not_publish_a_receipt(self):
        data = b"GET /direct HTTP/1.1\r\nHost: fixture\r\n\r\n"
        for drain_error, close_error in (
            (OSError("response write failed"), None),
            (None, TimeoutError("close timed out")),
            (None, OSError("close failed")),
        ):
            error = drain_error or close_error
            with self.subTest(error=str(error)):
                recorder = Recorder("http")
                writer = SimpleNamespace(
                    write=Mock(),
                    drain=AsyncMock(side_effect=drain_error),
                    close=Mock(),
                    wait_closed=AsyncMock(side_effect=close_error),
                )
                await recorder.handle(reader(data), writer)
                writer.write.assert_called_once()
                writer.drain.assert_awaited_once()
                writer.close.assert_called_once()
                writer.wait_closed.assert_awaited_once()
                self.assertEqual(recorder.errors, [str(error)])
                self.assertEqual(recorder.receipts, [])

    async def test_recorder_releases_finished_handlers_and_reports_failure(self):
        recorder = Recorder("http")
        with patch.object(recorder, "handle", new=AsyncMock()):
            recorder.accept(None, None)
            self.assertEqual(len(recorder.tasks), 1)
            task = next(iter(recorder.tasks))
            await task
        self.assertEqual(recorder.tasks, set())

        failed_handler = AsyncMock(side_effect=RuntimeError("handler failed"))
        with patch.object(recorder, "handle", new=failed_handler):
            recorder.accept(None, None)
            self.assertEqual(len(recorder.tasks), 1)
            task = next(iter(recorder.tasks))
            with self.assertRaisesRegex(RuntimeError, "handler failed"):
                await task
        self.assertEqual(recorder.tasks, {task})
        with self.assertRaisesRegex(RuntimeError, "handler failed"):
            await recorder.stop()
        self.assertEqual(recorder.tasks, set())

    async def test_recorder_joins_other_handlers_before_raising(self):
        recorder = Recorder("http")
        loop = asyncio.get_running_loop()
        failed = loop.create_future()
        failed.set_exception(RuntimeError("handler failed"))
        active = loop.create_future()
        recorder.tasks.update((failed, active))
        observed = loop.create_future()
        gather = asyncio.gather

        def observe_gather(*tasks, **options):
            joined = gather(*tasks, **options)
            # Observe after gather handles the failure and before the peer can finish.
            failed.add_done_callback(lambda _: observed.set_result(joined.done()))
            return joined

        with patch("recorders.asyncio.gather", new=observe_gather):
            shutdown = asyncio.create_task(recorder.stop())
            completed_early = await observed
            active.set_result(None)
            with self.assertRaisesRegex(RuntimeError, "handler failed"):
                await shutdown
        self.assertFalse(completed_early)
        self.assertEqual(recorder.tasks, set())

    async def test_head_response_has_no_body(self):
        recorder = Recorder("http")
        writer = SimpleNamespace(
            write=Mock(),
            drain=AsyncMock(),
            close=Mock(),
            wait_closed=AsyncMock(),
        )
        await recorder.handle(reader(b"HEAD / HTTP/1.1\r\n\r\n"), writer)
        writer.write.assert_called_once_with(
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n"
        )
        self.assertEqual([item["method"] for item in recorder.receipts], [b"HEAD"])
        self.assertEqual(recorder.errors, [])

    async def test_error_connection_is_not_a_receipt(self):
        recorder = Recorder("fcgi")
        port = await recorder.start()
        try:
            stream, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(fcgi_record(5, b""))
            await writer.drain()
            self.assertEqual(await stream.read(), b"")
            writer.close()
            await writer.wait_closed()
            await recorder.stop()
            self.assertEqual(recorder.receipts, [])
            self.assertEqual(recorder.errors, ["STDIN before PARAMS completion"])
        finally:
            await recorder.stop()


if __name__ == "__main__":
    unittest.main()
